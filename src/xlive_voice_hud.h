#pragma once
// xlive_voice_hud.h - B2c-142: WASAPI Voice Chat (16kHz IMA-ADPCM 4:1, T Toggle Mute)
// + 8-band Goertzel Spectrum + Custom/Procedural Dark Souls Avatars (zero duplicates)
// + Pure Direct3D 9 Radial White Waveform HUD inside XLiveRender (ZERO d3d9.dll hooks, Reset-safe).

#include <math.h>

// ---------------------------------------------------------------------------
// Config & State
// ---------------------------------------------------------------------------
static bool  g_voiceEnabled = true;
static int   g_voiceVk = 'T';          // default VK_T (0x54) Toggle Mute
static volatile LONG g_voiceMuted = 0; // 0 = unmuted (live mic), 1 = muted
static float g_voiceVolume = 1.0f;
static char  g_voiceAvatarPath[MAX_PATH] = "coop_avatar.png";
static volatile DWORD g_textInputHeartbeat = 0;
static DWORD g_prevTextBeat = 0;
static DWORD g_lastTextInputTick = 0;

static SOCKET g_voiceSock = INVALID_SOCKET;
static HANDLE g_voiceCapThread = NULL;
static HANDLE g_voiceRenThread = NULL;
static volatile LONG g_voiceStop = 0;

// ---------------------------------------------------------------------------
// Wire Packet (180 bytes - fits cleanly in single UDP datagram on LAN & WAN)
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct VoiceAudioPkt {
    DWORD     magic;          // 0x494F5658 ('XVOI')
    BYTE      type;           // 1=audio, 2=avatar_chunk, 3=avatar_req
    BYTE      slotId;         // 0..3
    WORD      seq;
    ULONGLONG senderXuid;
    short     adpcmPred;
    BYTE      adpcmIdx;
    BYTE      flags;          // bit0=talking
    BYTE      adpcmData[160]; // 320 samples @ 4-bit (20ms @ 16kHz)
};
struct VoiceAvatarChunkPkt {
    DWORD     magic;          // 0x494F5658 ('XVOI')
    BYTE      type;           // 2
    BYTE      chunkIdx;       // 0..N-1
    BYTE      totalChunks;    // total chunks
    BYTE      payloadLen;     // up to 160 bytes
    ULONGLONG senderXuid;
    DWORD     totalSize;      // total PNG bytes (<= 16384)
    BYTE      data[160];
};
#pragma pack(pop)
static_assert(sizeof(VoiceAudioPkt) == 180, "VoiceAudioPkt size mismatch");

// ---------------------------------------------------------------------------
// IMA-ADPCM 4:1 Codec (self-contained per 20ms frame -> immune to packet loss)
// ---------------------------------------------------------------------------
static const int kImaIndexTbl[16] = { -1,-1,-1,-1, 2,4,6,8, -1,-1,-1,-1, 2,4,6,8 };
static const int kImaStepTbl[89] = {
    7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,
    107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,
    724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,
    3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,
    15289,16818,18500,20350,22385,24623,27086,29794,32767
};

static void ima_encode_320(const short in[320], BYTE out[160], short *predOut, BYTE *idxOut) {
    int pred = in[0];
    int idx = 0;
    *predOut = (short)pred;
    *idxOut = 0;
    for (int i = 0; i < 320; i++) {
        int step = kImaStepTbl[idx];
        int diff = (int)in[i] - pred;
        int code = 0;
        if (diff < 0) { code = 8; diff = -diff; }
        int vpdiff = step >> 3;
        if (diff >= step)       { code |= 4; diff -= step; vpdiff += step; }
        step >>= 1;
        if (diff >= step)       { code |= 2; diff -= step; vpdiff += step; }
        step >>= 1;
        if (diff >= step)       { code |= 1; vpdiff += step; }
        pred += (code & 8) ? -vpdiff : vpdiff;
        if (pred > 32767) pred = 32767;
        else if (pred < -32768) pred = -32768;
        idx += kImaIndexTbl[code];
        if (idx < 0) idx = 0;
        else if (idx > 88) idx = 88;
        if ((i & 1) == 0) out[i >> 1] = (BYTE)(code & 0x0F);
        else out[i >> 1] |= (BYTE)((code & 0x0F) << 4);
    }
}

static void ima_decode_320(const BYTE in[160], short predIn, BYTE idxIn, short out[320]) {
    int pred = (int)predIn;
    int idx = (idxIn > 88) ? 88 : (int)idxIn;
    for (int i = 0; i < 320; i++) {
        int code = ((i & 1) == 0) ? (in[i >> 1] & 0x0F) : ((in[i >> 1] >> 4) & 0x0F);
        int step = kImaStepTbl[idx];
        int vpdiff = step >> 3;
        if (code & 4) vpdiff += step;
        if (code & 2) vpdiff += step >> 1;
        if (code & 1) vpdiff += step >> 2;
        pred += (code & 8) ? -vpdiff : vpdiff;
        if (pred > 32767) pred = 32767;
        else if (pred < -32768) pred = -32768;
        idx += kImaIndexTbl[code];
        if (idx < 0) idx = 0;
        else if (idx > 88) idx = 88;
        out[i] = (short)pred;
    }
}

// ---------------------------------------------------------------------------
// 8-Band Goertzel Spectrum Extractor + RMS (320 samples @ 16kHz)
// ---------------------------------------------------------------------------
static float g_hannWin[320];
static float g_goertzelCoeff[8];
static bool  g_dspInit = false;
static void voice_dsp_init() {
    if (g_dspInit) return;
    g_dspInit = true;
    const float kPi = 3.14159265358979f;
    for (int n = 0; n < 320; n++) g_hannWin[n] = 0.5f * (1.0f - cosf(2.0f * kPi * n / 319.0f));
    const float freqs[8] = { 150.f, 275.f, 450.f, 750.f, 1200.f, 1950.f, 3200.f, 5200.f };
    for (int b = 0; b < 8; b++) g_goertzelCoeff[b] = 2.0f * cosf(2.0f * kPi * freqs[b] / 16000.0f);
}

static void voice_analyze_frame(const short pcm[320], float *rmsOut, float bandsOut[8]) {
    voice_dsp_init();
    float sumSq = 0.0f;
    float xw[320];
    for (int n = 0; n < 320; n++) {
        float v = (float)pcm[n] / 32768.0f;
        sumSq += v * v;
        xw[n] = v * g_hannWin[n];
    }
    *rmsOut = sqrtf(sumSq / 320.0f);
    const float gain[8] = { 12.f, 14.f, 16.f, 18.f, 22.f, 26.f, 30.f, 34.f };
    const float denom = logf(1.0f + 4.5f);
    for (int b = 0; b < 8; b++) {
        float c = g_goertzelCoeff[b], s1 = 0.0f, s2 = 0.0f;
        for (int n = 0; n < 320; n++) {
            float s0 = xw[n] + c * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        float pwr = s1 * s1 + s2 * s2 - s1 * s2 * c;
        if (pwr < 0.0f) pwr = 0.0f;
        float mag = sqrtf(pwr) / 160.0f;
        float v = logf(1.0f + mag * gain[b]) / denom;
        if (v < 0.0f) v = 0.0f;
        if (v > 1.0f) v = 1.0f;
        bandsOut[b] = v;
    }
}

// ---------------------------------------------------------------------------
// Speaker Slots (0 = local self, 1..3 = up to 3 remote peers)
// ---------------------------------------------------------------------------
struct VoiceSpeakerHud {
    ULONGLONG xuid;
    bool      talking;
    float     rawAmp;
    float     rawBands[8];
    float     envAmp;
    float     envBands[8];
    float     holdTimer;
    float     vis;        // 0..1 linear fade progress
    float     smoothX;    // smooth horizontal position lerp
    DWORD     lastFrameTick;
    int       presetIdx;  // 0..3 unique built-in crest
    bool      hasCustom;
    BYTE      customBgra[64 * 64 * 4]; // A8R8G8B8 premasked
    bool      texDirty;
    IDirect3DTexture9 *tex;
};

static CRITICAL_SECTION g_voiceCS;
static volatile LONG g_voiceCSInit = 0;
static VoiceSpeakerHud g_spk[4]; // 0 = self, 1..3 = remote

// Per-remote-peer jitter buffer (10 slots x 320 samples)
struct VoiceJitterBuf {
    ULONGLONG xuid;
    bool      active;
    short     frames[10][320];
    bool      present[10];
    WORD      headSeq;
    WORD      playSeq;
    int       buffered;
    short     lastFrame[320];
    DWORD     lastRxTick;
};
static VoiceJitterBuf g_jit[3];

// Local custom avatar PNG buffer for chunked transfer
static BYTE  g_localAvatarPng[16384];
static DWORD g_localAvatarPngLen = 0;
static bool  g_hasLocalCustomAvatar = false;

// Remote custom avatar reassembly
struct AvatarRxBuf {
    ULONGLONG xuid;
    DWORD     totalSize;
    BYTE      totalChunks;
    DWORD     gotMask; // supports up to 32 chunks (~5KB) — extended below with bool array
    bool      got[104];
    BYTE      data[16384];
};
static AvatarRxBuf g_avRx[3];

static void voice_cs_ensure() {
    if (g_voiceCSInit != 2) {
        if (InterlockedCompareExchange(&g_voiceCSInit, 1, 0) == 0) {
            InitializeCriticalSection(&g_voiceCS);
            InterlockedExchange(&g_voiceCSInit, 2);
        } else {
            while (g_voiceCSInit != 2) Sleep(0);
        }
    }
}

// ---------------------------------------------------------------------------
// Avatar Generation (4 Distinct Procedural Dark Souls Crests + GDI+ PNG Loader)
// ---------------------------------------------------------------------------
static void voice_apply_circle_mask(BYTE bgra[64 * 64 * 4]) {
    for (int y = 0; y < 64; y++) {
        for (int x = 0; x < 64; x++) {
            float dx = (float)x - 31.5f;
            float dy = (float)y - 31.5f;
            float dist = sqrtf(dx * dx + dy * dy);
            float m = (30.5f - dist) / 1.5f;
            if (m < 0.0f) m = 0.0f;
            if (m > 1.0f) m = 1.0f;
            BYTE *p = bgra + (y * 64 + x) * 4;
            p[3] = (BYTE)(p[3] * m);
        }
    }
}

static void voice_gen_crest(int preset, BYTE bgra[64 * 64 * 4]) {
    // 0: Sunlight Medallion (Gold), 1: Elite Knight Helm (Steel Blue),
    // 2: Darksign Ember (Fiery Orange), 3: Darkmoon Crest (Silver Cyan)
    const BYTE bg[4][3]  = { {20,28,48}, {36,28,24}, {18,16,20}, {40,26,20} };
    const BYTE fg[4][3]  = { {55,195,245}, {210,190,165}, {40,115,255}, {235,215,170} };
    const BYTE ac[4][3]  = { {110,230,255}, {140,165,205}, {95,185,255}, {245,235,210} };
    int p = preset & 3;
    for (int y = 0; y < 64; y++) {
        for (int x = 0; x < 64; x++) {
            float fx = ((float)x - 31.5f) / 31.5f;
            float fy = ((float)y - 31.5f) / 31.5f;
            float r = sqrtf(fx * fx + fy * fy);
            float ang = atan2f(fy, fx);
            float br = bg[p][2], bgg = bg[p][1], bb = bg[p][0];
            float shade = 1.0f - r * 0.45f;
            if (shade < 0.25f) shade = 0.25f;
            float R = br * shade, G = bgg * shade, B = bb * shade;

            float mix = 0.0f;
            if (p == 0) {
                // Sunlight Medallion: central disc + 12 wavy sun rays
                float ray = 0.55f + 0.26f * cosf(ang * 8.0f + sinf(r * 9.0f));
                if (r < 0.34f || (r < ray && fabs(sinf(ang * 4.0f)) > 0.22f)) mix = 1.0f;
                if (r < 0.20f) mix = 0.85f;
            } else if (p == 1) {
                // Elite Knight Helm silhouette + visor slit + plume
                bool helm = (r < 0.62f && fy < 0.65f && fabs(fx) < 0.48f - fy * 0.08f);
                bool visor = (fabs(fy + 0.04f) < 0.07f && fabs(fx) < 0.34f);
                bool slit  = (fabs(fx) < 0.055f && fy > -0.10f && fy < 0.42f);
                if (helm) mix = 0.92f;
                if (visor || slit) mix = 0.15f;
            } else if (p == 2) {
                // Darksign: glowing ember ring around obsidian core
                float d = (float)fabs(r - 0.48f);
                if (d < 0.12f) mix = 1.0f - d / 0.12f;
                if (fy < -0.25f && fabs(fx) < 0.28f && r < 0.78f) mix = (mix > 0.6f) ? mix : 0.65f;
            } else {
                // Darkmoon Silver Crest: crescent moon + thin vertical blade
                float dOuter = sqrtf((fx + 0.05f)*(fx + 0.05f) + fy*fy);
                float dInner = sqrtf((fx - 0.18f)*(fx - 0.18f) + fy*fy);
                if (dOuter < 0.56f && dInner > 0.42f) mix = 1.0f;
                if (fabs(fx) < 0.05f && fabs(fy) < 0.66f) mix = 0.95f;
            }
            if (mix > 0.0f) {
                R = R * (1.0f - mix) + (fg[p][2] * (0.7f + 0.3f * (1.0f - r))) * mix;
                G = G * (1.0f - mix) + (fg[p][1] * (0.7f + 0.3f * (1.0f - r))) * mix;
                B = B * (1.0f - mix) + (fg[p][0] * (0.7f + 0.3f * (1.0f - r))) * mix;
                if (r < 0.22f && p != 1) {
                    R = (R + ac[p][2]) * 0.5f; G = (G + ac[p][1]) * 0.5f; B = (B + ac[p][0]) * 0.5f;
                }
            }
            BYTE *dst = bgra + (y * 64 + x) * 4;
            dst[0] = (BYTE)((B > 255) ? 255 : (B < 0 ? 0 : B));
            dst[1] = (BYTE)((G > 255) ? 255 : (G < 0 ? 0 : G));
            dst[2] = (BYTE)((R > 255) ? 255 : (R < 0 ? 0 : R));
            dst[3] = 255;
        }
    }
    voice_apply_circle_mask(bgra);
}

static bool voice_decode_image_bytes_to_bgra64(const BYTE *imgBytes, DWORD imgLen, BYTE outBgra[64 * 64 * 4]) {
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, imgLen);
    if (!hMem) return false;
    void *ptr = GlobalLock(hMem);
    if (!ptr) { GlobalFree(hMem); return false; }
    memcpy(ptr, imgBytes, imgLen);
    GlobalUnlock(hMem);
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(hMem, TRUE, &stm) != S_OK || !stm) { GlobalFree(hMem); return false; }
    bool ok = false;
    {
        Gdiplus::Bitmap src(stm);
        if (src.GetLastStatus() == Gdiplus::Ok) {
            UINT sw = src.GetWidth(), sh = src.GetHeight();
            if (sw > 0 && sh > 0) {
                UINT side = (sw < sh) ? sw : sh;
                UINT sx = (sw - side) / 2, sy = (sh - side) / 2;
                Gdiplus::Bitmap dst(64, 64, PixelFormat32bppARGB);
                Gdiplus::Graphics g(&dst);
                g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
                g.DrawImage(&src, Gdiplus::Rect(0, 0, 64, 64), (INT)sx, (INT)sy, (INT)side, (INT)side, Gdiplus::UnitPixel);
                Gdiplus::BitmapData bd;
                Gdiplus::Rect rc(0, 0, 64, 64);
                if (dst.LockBits(&rc, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bd) == Gdiplus::Ok) {
                    for (int y = 0; y < 64; y++) {
                        memcpy(outBgra + y * 64 * 4, (BYTE *)bd.Scan0 + y * bd.Stride, 64 * 4);
                    }
                    dst.UnlockBits(&bd);
                    voice_apply_circle_mask(outBgra);
                    ok = true;
                }
            }
        }
    }
    stm->Release();
    return ok;
}

static bool voice_load_local_custom_avatar(const char *dllDirPath) {
    if (!g_voiceAvatarPath[0]) return false;
    char full[MAX_PATH];
    if (g_voiceAvatarPath[1] == ':' || (g_voiceAvatarPath[0] == '\\' && g_voiceAvatarPath[1] == '\\'))
        strncpy(full, g_voiceAvatarPath, MAX_PATH - 1);
    else
        _snprintf_s(full, MAX_PATH, _TRUNCATE, "%s%s", dllDirPath, g_voiceAvatarPath);
    full[MAX_PATH - 1] = 0;

    HANDLE hF = CreateFileA(full, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hF == INVALID_HANDLE_VALUE) return false;
    DWORD sz = GetFileSize(hF, NULL);
    if (sz == 0 || sz > 2 * 1024 * 1024) { CloseHandle(hF); return false; }
    BYTE *raw = (BYTE *)malloc(sz);
    DWORD rd = 0;
    bool readOk = raw && ReadFile(hF, raw, sz, &rd, NULL) && rd == sz;
    CloseHandle(hF);
    if (!readOk) { free(raw); return false; }

    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR tok = 0;
    if (Gdiplus::GdiplusStartup(&tok, &gsi, NULL) != Gdiplus::Ok) { free(raw); return false; }

    bool ok = false;
    BYTE bgra[64 * 64 * 4];
    if (voice_decode_image_bytes_to_bgra64(raw, sz, bgra)) {
        // Re-encode 64x64 PNG for compact UDP transfer to peers
        CLSID pngClsid;
        UINT num = 0, csz = 0;
        Gdiplus::GetImageEncodersSize(&num, &csz);
        Gdiplus::ImageCodecInfo *info = csz ? (Gdiplus::ImageCodecInfo *)malloc(csz) : NULL;
        bool gotClsid = false;
        if (info && Gdiplus::GetImageEncoders(num, csz, info) == Gdiplus::Ok) {
            for (UINT i = 0; i < num; i++) {
                if (wcscmp(info[i].MimeType, L"image/png") == 0) { pngClsid = info[i].Clsid; gotClsid = true; break; }
            }
        }
        if (info) free(info);

        if (gotClsid) {
            Gdiplus::Bitmap bmp64(64, 64, 64 * 4, PixelFormat32bppARGB, bgra);
            IStream *outStm = NULL;
            if (CreateStreamOnHGlobal(NULL, TRUE, &outStm) == S_OK && outStm) {
                if (bmp64.Save(outStm, &pngClsid, NULL) == Gdiplus::Ok) {
                    STATSTG st;
                    if (outStm->Stat(&st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart <= sizeof(g_localAvatarPng)) {
                        LARGE_INTEGER z = {0}; outStm->Seek(z, STREAM_SEEK_SET, NULL);
                        ULONG got = 0;
                        outStm->Read(g_localAvatarPng, (ULONG)st.cbSize.QuadPart, &got);
                        g_localAvatarPngLen = got;
                    }
                }
                outStm->Release();
            }
        }
        voice_cs_ensure();
        EnterCriticalSection(&g_voiceCS);
        memcpy(g_spk[0].customBgra, bgra, sizeof(bgra));
        g_spk[0].hasCustom = true;
        g_spk[0].texDirty = true;
        LeaveCriticalSection(&g_voiceCS);
        g_hasLocalCustomAvatar = true;
        ok = true;
    }
    Gdiplus::GdiplusShutdown(tok);
    free(raw);
    return ok;
}

// Forward hooks implemented in xlivelite.cpp
static void voice_broadcast_packet(const void *buf, int len, WORD wanChan);
extern ULONGLONG g_myXuid;
extern int g_portSlot;
extern WORD g_listenPort;

static void voice_broadcast_my_avatar() {
    if (!g_hasLocalCustomAvatar || g_localAvatarPngLen == 0) return;
    DWORD total = g_localAvatarPngLen;
    BYTE totalChunks = (BYTE)((total + 159) / 160);
    if (totalChunks > 100) return;
    for (BYTE ci = 0; ci < totalChunks; ci++) {
        VoiceAvatarChunkPkt p;
        memset(&p, 0, sizeof(p));
        p.magic = 0x494F5658;
        p.type = 2;
        p.chunkIdx = ci;
        p.totalChunks = totalChunks;
        DWORD off = (DWORD)ci * 160;
        DWORD n = (total - off > 160) ? 160 : (total - off);
        p.payloadLen = (BYTE)n;
        p.senderXuid = g_myXuid;
        p.totalSize = total;
        memcpy(p.data, g_localAvatarPng + off, n);
        voice_broadcast_packet(&p, (int)sizeof(p), XLP_CHAN_AVATAR);
        Sleep(2);
    }
}

// Assign unique default crest indices (0..3) based on sorted XUIDs across self + peers
static int voice_find_or_alloc_spk(ULONGLONG xuid) {
    if (xuid == 0 || xuid == g_myXuid) return 0;
    for (int i = 1; i < 4; i++) {
        if (g_spk[i].xuid == xuid) return i;
    }
    for (int i = 1; i < 4; i++) {
        if (g_spk[i].xuid == 0) {
            g_spk[i].xuid = xuid;
            // Deterministic distinct preset avoiding self's preset
            int p = (int)((xuid ^ (xuid >> 16)) & 3);
            if (p == g_spk[0].presetIdx) p = (p + 1) & 3;
            for (int j = 1; j < 4; j++) {
                if (j != i && g_spk[j].xuid != 0 && g_spk[j].presetIdx == p) { p = (p + 1) & 3; j = 0; }
            }
            g_spk[i].presetIdx = p;
            g_spk[i].texDirty = true;
            return i;
        }
    }
    return -1;
}

static void voice_on_raw_packet(const BYTE *data, int len, IN_ADDR fromVirt) {
    (void)fromVirt;
    if (!g_voiceEnabled || len < 8) return;
    DWORD magic = 0; memcpy(&magic, data, 4);
    if (magic != 0x494F5658) return;
    BYTE type = data[4];
    if (type == 1 && len >= (int)sizeof(VoiceAudioPkt)) {
        const VoiceAudioPkt *p = (const VoiceAudioPkt *)data;
        if (p->senderXuid == 0 || p->senderXuid == g_myXuid) return;
        short pcm[320];
        ima_decode_320(p->adpcmData, p->adpcmPred, p->adpcmIdx, pcm);
        voice_cs_ensure();
        EnterCriticalSection(&g_voiceCS);
        voice_find_or_alloc_spk(p->senderXuid);
        int ji = -1;
        for (int i = 0; i < 3; i++) if (g_jit[i].active && g_jit[i].xuid == p->senderXuid) { ji = i; break; }
        if (ji < 0) for (int i = 0; i < 3; i++) if (!g_jit[i].active) { ji = i; g_jit[i].active = true; g_jit[i].xuid = p->senderXuid; g_jit[i].playSeq = p->seq; g_jit[i].headSeq = p->seq; g_jit[i].buffered = 0; memset(g_jit[i].present, 0, sizeof(g_jit[i].present)); break; }
        if (ji >= 0) {
            int slot = p->seq % 10;
            memcpy(g_jit[ji].frames[slot], pcm, sizeof(pcm));
            g_jit[ji].present[slot] = true;
            g_jit[ji].headSeq = p->seq;
            g_jit[ji].lastRxTick = GetTickCount();
            if (g_jit[ji].buffered < 10) g_jit[ji].buffered++;
            if ((short)(p->seq - g_jit[ji].playSeq) > 6) g_jit[ji].playSeq = (WORD)(p->seq - 2);
        }
        LeaveCriticalSection(&g_voiceCS);
    } else if (type == 2 && len >= (int)sizeof(VoiceAvatarChunkPkt)) {
        const VoiceAvatarChunkPkt *p = (const VoiceAvatarChunkPkt *)data;
        if (p->senderXuid == 0 || p->senderXuid == g_myXuid) return;
        if (p->totalSize == 0 || p->totalSize > 16384 || p->totalChunks == 0 || p->totalChunks > 103 || p->chunkIdx >= p->totalChunks) return;
        DWORD off = (DWORD)p->chunkIdx * 160;
        if (off + p->payloadLen > p->totalSize) return;
        voice_cs_ensure();
        EnterCriticalSection(&g_voiceCS);
        int ai = -1;
        for (int i = 0; i < 3; i++) if (g_avRx[i].xuid == p->senderXuid) { ai = i; break; }
        if (ai < 0) for (int i = 0; i < 3; i++) if (g_avRx[i].xuid == 0) { ai = i; memset(&g_avRx[i], 0, sizeof(AvatarRxBuf)); g_avRx[i].xuid = p->senderXuid; break; }
        if (ai >= 0) {
            if (g_avRx[ai].totalSize != p->totalSize || g_avRx[ai].totalChunks != p->totalChunks) {
                memset(&g_avRx[ai], 0, sizeof(AvatarRxBuf));
                g_avRx[ai].xuid = p->senderXuid;
                g_avRx[ai].totalSize = p->totalSize;
                g_avRx[ai].totalChunks = p->totalChunks;
            }
            memcpy(g_avRx[ai].data + off, p->data, p->payloadLen);
            g_avRx[ai].got[p->chunkIdx] = true;
            bool done = true;
            for (BYTE k = 0; k < p->totalChunks; k++) if (!g_avRx[ai].got[k]) { done = false; break; }
            if (done) {
                BYTE copyPng[16384];
                DWORD sz = g_avRx[ai].totalSize;
                memcpy(copyPng, g_avRx[ai].data, sz);
                memset(&g_avRx[ai], 0, sizeof(AvatarRxBuf));
                LeaveCriticalSection(&g_voiceCS);
                Gdiplus::GdiplusStartupInput gsi; ULONG_PTR tok = 0;
                if (Gdiplus::GdiplusStartup(&tok, &gsi, NULL) == Gdiplus::Ok) {
                    BYTE bgra[64 * 64 * 4];
                    if (voice_decode_image_bytes_to_bgra64(copyPng, sz, bgra)) {
                        EnterCriticalSection(&g_voiceCS);
                        int si = voice_find_or_alloc_spk(p->senderXuid);
                        if (si >= 1) {
                            memcpy(g_spk[si].customBgra, bgra, sizeof(bgra));
                            g_spk[si].hasCustom = true;
                            g_spk[si].texDirty = true;
                        }
                        LeaveCriticalSection(&g_voiceCS);
                    }
                    Gdiplus::GdiplusShutdown(tok);
                }
                return;
            }
        }
        LeaveCriticalSection(&g_voiceCS);
    }
}

// ---------------------------------------------------------------------------
// WASAPI Capture & Multi-Peer Render Threads (COINIT_MULTITHREADED)
// ---------------------------------------------------------------------------
static const IID kIID_MMDevEnum   = __uuidof(IMMDeviceEnumerator);
static const CLSID kCLSID_MMDevEnum = __uuidof(MMDeviceEnumerator);
static const IID kIID_AudioClient = __uuidof(IAudioClient);
static const IID kIID_CaptureCli  = __uuidof(IAudioCaptureClient);
static const IID kIID_RenderCli   = __uuidof(IAudioRenderClient);

static void voice_fill_16k_fmt(WAVEFORMATEX *wfx) {
    memset(wfx, 0, sizeof(*wfx));
    wfx->wFormatTag = WAVE_FORMAT_PCM;
    wfx->nChannels = 1;
    wfx->nSamplesPerSec = 16000;
    wfx->wBitsPerSample = 16;
    wfx->nBlockAlign = 2;
    wfx->nAvgBytesPerSec = 32000;
}

static DWORD WINAPI voice_capture_thread(LPVOID) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WORD seq = 0;
    short accum[320];
    int accumN = 0;
    bool wasTalking = false;
    DWORD lastAvatarTx = 0;

    while (!InterlockedCompareExchange(&g_voiceStop, 0, 0)) {
        IMMDeviceEnumerator *en = NULL;
        IMMDevice *dev = NULL;
        IAudioClient *ac = NULL;
        IAudioCaptureClient *cc = NULL;
        HRESULT hr = CoCreateInstance(kCLSID_MMDevEnum, NULL, CLSCTX_ALL, kIID_MMDevEnum, (void **)&en);
        if (SUCCEEDED(hr) && en) {
            hr = en->GetDefaultAudioEndpoint(eCapture, eCommunications, &dev);
            if (FAILED(hr)) hr = en->GetDefaultAudioEndpoint(eCapture, eConsole, &dev);
        }
        if (SUCCEEDED(hr) && dev) hr = dev->Activate(kIID_AudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        if (SUCCEEDED(hr) && ac) {
            WAVEFORMATEX wfx; voice_fill_16k_fmt(&wfx);
            // AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY
            DWORD fl = 0x80000000u | 0x08000000u;
            hr = ac->Initialize(AUDCLNT_SHAREMODE_SHARED, fl, 400000, 0, &wfx, NULL);
            if (SUCCEEDED(hr)) hr = ac->GetService(kIID_CaptureCli, (void **)&cc);
            if (SUCCEEDED(hr) && cc) hr = ac->Start();
        }
        if (FAILED(hr) || !cc) {
            if (cc) cc->Release(); if (ac) ac->Release(); if (dev) dev->Release(); if (en) en->Release();
            Sleep(1500);
            continue;
        }
        logf("VOICE capture started (16kHz IMA-ADPCM, key=VK_0x%X, B2c-142)", g_voiceVk);

        while (!InterlockedCompareExchange(&g_voiceStop, 0, 0)) {
            DWORD now = GetTickCount();
            if (g_hasLocalCustomAvatar && (lastAvatarTx == 0 || (now - lastAvatarTx) > 25000u)) {
                voice_broadcast_my_avatar();
                lastAvatarTx = now;
            }
            // Also drain LAN UDP voice socket packets
            if (g_voiceSock != INVALID_SOCKET) {
                for (int k = 0; k < 16; k++) {
                    BYTE rx[256]; sockaddr_in fr; int fl = sizeof(fr);
                    int r = recvfrom(g_voiceSock, (char *)rx, sizeof(rx), 0, (sockaddr *)&fr, &fl);
                    if (r <= 0) break;
                    voice_on_raw_packet(rx, r, fr.sin_addr);
                }
            }
            UINT32 pktLen = 0;
            if (FAILED(cc->GetNextPacketSize(&pktLen))) break;
            if (pktLen == 0) { Sleep(5); continue; }
            while (pktLen > 0) {
                BYTE *data = NULL; UINT32 frames = 0; DWORD flags = 0;
                if (FAILED(cc->GetBuffer(&data, &frames, &flags, NULL, NULL))) { pktLen = 0; break; }
                const short *samples = (const short *)data;
                bool silent = ((flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0) || !samples;
                for (UINT32 i = 0; i < frames; i++) {
                    accum[accumN++] = silent ? 0 : samples[i];
                    if (accumN == 320) {
                        accumN = 0;
                        bool muted = (InterlockedCompareExchange(&g_voiceMuted, 0, 0) != 0);
                        float rms = 0.0f, bands[8] = {0};
                        if (!muted) voice_analyze_frame(accum, &rms, bands);
                        bool talking = !muted && (wasTalking ? (rms > 0.00975f) : (rms > 0.015f));
                        wasTalking = talking;
                        voice_cs_ensure();
                        EnterCriticalSection(&g_voiceCS);
                        g_spk[0].talking = talking;
                        g_spk[0].rawAmp = talking ? ((rms * 6.0f > 1.0f) ? 1.0f : rms * 6.0f) : 0.0f;
                        for (int b = 0; b < 8; b++) g_spk[0].rawBands[b] = talking ? bands[b] : 0.0f;
                        if (talking) g_spk[0].lastFrameTick = GetTickCount();
                        LeaveCriticalSection(&g_voiceCS);
                        if (talking) {
                            VoiceAudioPkt p;
                            p.magic = 0x494F5658;
                            p.type = 1;
                            p.slotId = (BYTE)(g_portSlot & 3);
                            p.seq = seq++;
                            p.senderXuid = g_myXuid;
                            p.flags = 1;
                            ima_encode_320(accum, p.adpcmData, &p.adpcmPred, &p.adpcmIdx);
                            voice_broadcast_packet(&p, (int)sizeof(p), XLP_CHAN_VOICE);
                        }
                    }
                }
                cc->ReleaseBuffer(frames);
                if (FAILED(cc->GetNextPacketSize(&pktLen))) break;
            }
        }
        ac->Stop();
        cc->Release(); ac->Release(); dev->Release(); en->Release();
    }
    CoUninitialize();
    return 0;
}

static DWORD WINAPI voice_render_thread(LPVOID) {
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    while (!InterlockedCompareExchange(&g_voiceStop, 0, 0)) {
        IMMDeviceEnumerator *en = NULL;
        IMMDevice *dev = NULL;
        IAudioClient *ac = NULL;
        IAudioRenderClient *rc = NULL;
        UINT32 bufFrames = 0;
        HRESULT hr = CoCreateInstance(kCLSID_MMDevEnum, NULL, CLSCTX_ALL, kIID_MMDevEnum, (void **)&en);
        if (SUCCEEDED(hr) && en) {
            hr = en->GetDefaultAudioEndpoint(eRender, eCommunications, &dev);
            if (FAILED(hr)) hr = en->GetDefaultAudioEndpoint(eRender, eConsole, &dev);
        }
        if (SUCCEEDED(hr) && dev) hr = dev->Activate(kIID_AudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        if (SUCCEEDED(hr) && ac) {
            WAVEFORMATEX wfx; voice_fill_16k_fmt(&wfx);
            DWORD fl = 0x80000000u | 0x08000000u;
            hr = ac->Initialize(AUDCLNT_SHAREMODE_SHARED, fl, 600000, 0, &wfx, NULL);
            if (SUCCEEDED(hr)) hr = ac->GetBufferSize(&bufFrames);
            if (SUCCEEDED(hr)) hr = ac->GetService(kIID_RenderCli, (void **)&rc);
            if (SUCCEEDED(hr) && rc) hr = ac->Start();
        }
        if (FAILED(hr) || !rc || bufFrames < 320) {
            if (rc) rc->Release(); if (ac) ac->Release(); if (dev) dev->Release(); if (en) en->Release();
            Sleep(1500);
            continue;
        }
        while (!InterlockedCompareExchange(&g_voiceStop, 0, 0)) {
            UINT32 pad = 0;
            if (FAILED(ac->GetCurrentPadding(&pad))) break;
            if ((bufFrames - pad) < 320) { Sleep(5); continue; }
            float mix[320]; memset(mix, 0, sizeof(mix));
            bool anyAudio = false;
            DWORD now = GetTickCount();

            voice_cs_ensure();
            EnterCriticalSection(&g_voiceCS);
            for (int j = 0; j < 3; j++) {
                if (!g_jit[j].active) continue;
                if ((now - g_jit[j].lastRxTick) > 2500u) {
                    int si = voice_find_or_alloc_spk(g_jit[j].xuid);
                    if (si >= 1) g_spk[si].talking = false;
                    g_jit[j].active = false;
                    continue;
                }
                int slot = g_jit[j].playSeq % 10;
                short frame[320];
                bool got = false;
                if (g_jit[j].buffered >= 2 || g_jit[j].present[slot]) {
                    if (g_jit[j].present[slot]) {
                        memcpy(frame, g_jit[j].frames[slot], sizeof(frame));
                        g_jit[j].present[slot] = false;
                        memcpy(g_jit[j].lastFrame, frame, sizeof(frame));
                        if (g_jit[j].buffered > 0) g_jit[j].buffered--;
                        g_jit[j].playSeq++;
                        got = true;
                    } else if ((now - g_jit[j].lastRxTick) < 80u) {
                        for (int n = 0; n < 320; n++) frame[n] = (short)(g_jit[j].lastFrame[n] * 0.65f);
                        memcpy(g_jit[j].lastFrame, frame, sizeof(frame));
                        g_jit[j].playSeq++;
                        got = true;
                    }
                }
                int si = voice_find_or_alloc_spk(g_jit[j].xuid);
                if (got) {
                    anyAudio = true;
                    float rms = 0.0f, bands[8] = {0};
                    voice_analyze_frame(frame, &rms, bands);
                    if (si >= 1) {
                        g_spk[si].talking = (rms > 0.008f);
                        g_spk[si].rawAmp = g_spk[si].talking ? ((rms * 6.0f > 1.0f) ? 1.0f : rms * 6.0f) : 0.0f;
                        for (int b = 0; b < 8; b++) g_spk[si].rawBands[b] = g_spk[si].talking ? bands[b] : 0.0f;
                        if (g_spk[si].talking) g_spk[si].lastFrameTick = now;
                    }
                    for (int n = 0; n < 320; n++) mix[n] += ((float)frame[n] / 32768.0f) * g_voiceVolume;
                } else if (si >= 1 && (now - g_spk[si].lastFrameTick) > 60u) {
                    g_spk[si].talking = false;
                }
            }
            LeaveCriticalSection(&g_voiceCS);

            if (anyAudio) {
                BYTE *outPtr = NULL;
                if (SUCCEEDED(rc->GetBuffer(320, &outPtr)) && outPtr) {
                    short *dst = (short *)outPtr;
                    for (int n = 0; n < 320; n++) {
                        float x = mix[n];
                        float y = x / (1.0f + 0.25f * fabsf(x));
                        if (y > 1.0f) y = 1.0f; if (y < -1.0f) y = -1.0f;
                        dst[n] = (short)(y * 32767.0f);
                    }
                    rc->ReleaseBuffer(320, 0);
                }
            } else {
                Sleep(10);
            }
        }
        ac->Stop();
        rc->Release(); ac->Release(); dev->Release(); en->Release();
    }
    CoUninitialize();
    return 0;
}

static void voice_start(const char *dllDirPath, WORD listenPort) {
    if (!g_voiceEnabled || g_voiceCapThread) return;
    voice_cs_ensure();
    voice_dsp_init();
    g_spk[0].xuid = g_myXuid;
    g_spk[0].presetIdx = (int)((g_myXuid ^ (g_myXuid >> 16)) & 3);
    g_spk[0].texDirty = true;
    voice_load_local_custom_avatar(dllDirPath);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s != INVALID_SOCKET) {
        BOOL reuse = TRUE; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
        disable_udp_connreset(s);
        int bsz = 262144;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&bsz, sizeof(bsz));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&bsz, sizeof(bsz));
        u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);
        sockaddr_in sin; memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = INADDR_ANY;
        sin.sin_port = htons(xlp_voice_port(listenPort));
        if (bind(s, (const sockaddr *)&sin, sizeof(sin)) == 0) g_voiceSock = s;
        else closesocket(s);
    }
    InterlockedExchange(&g_voiceStop, 0);
    g_voiceCapThread = CreateThread(NULL, 0, voice_capture_thread, NULL, 0, NULL);
    g_voiceRenThread = CreateThread(NULL, 0, voice_render_thread, NULL, 0, NULL);
}

static void voice_stop(bool wait) {
    InterlockedExchange(&g_voiceStop, 1);
    if (wait) {
        if (g_voiceCapThread) { WaitForSingleObject(g_voiceCapThread, 400); CloseHandle(g_voiceCapThread); g_voiceCapThread = NULL; }
        if (g_voiceRenThread) { WaitForSingleObject(g_voiceRenThread, 400); CloseHandle(g_voiceRenThread); g_voiceRenThread = NULL; }
        if (g_voiceSock != INVALID_SOCKET) { closesocket(g_voiceSock); g_voiceSock = INVALID_SOCKET; }
    }
}

// ---------------------------------------------------------------------------
// Direct3D 9 Voice HUD Overlay (inside XLiveRender - ZERO d3d9.dll hooks!)
// ---------------------------------------------------------------------------
static IDirect3DDevice9 *g_d3dDev = NULL;
static DWORD g_hudLastTick = 0;
static float g_hudPhase = 0.0f;
static IDirect3DTexture9 *g_toastTexOn = NULL;
static IDirect3DTexture9 *g_toastTexMuted = NULL;
static volatile LONG g_toastStartTick = 0;
static volatile LONG g_toastMutedState = 0;
static const int kToastW = 260;
static const int kToastH = 52;

struct HudVtx {
    float x, y, z, rhw;
    DWORD col;
    float u, v;
};
static const DWORD kHudFvf = D3DFVF_XYZRHW | D3DFVF_DIFFUSE | D3DFVF_TEX1;

static void voice_hud_on_create_device(void *pDev, void *pPP) {
    (void)pPP;
    g_d3dDev = (IDirect3DDevice9 *)pDev;
}
static void voice_hud_on_reset_device(void *pPP) {
    (void)pPP;
    // Managed textures survive Reset() automatically; zero persistent D3DPOOL_DEFAULT objects!
}
static void voice_hud_on_destroy_device() {
    voice_cs_ensure();
    EnterCriticalSection(&g_voiceCS);
    for (int i = 0; i < 4; i++) {
        if (g_spk[i].tex) { g_spk[i].tex->Release(); g_spk[i].tex = NULL; }
        g_spk[i].texDirty = true;
    }
    if (g_toastTexOn) { g_toastTexOn->Release(); g_toastTexOn = NULL; }
    if (g_toastTexMuted) { g_toastTexMuted->Release(); g_toastTexMuted = NULL; }
    LeaveCriticalSection(&g_voiceCS);
    g_d3dDev = NULL;
}

static void voice_hud_pretranslate_msg(const MSG *msg) {
    if (!g_voiceEnabled || !msg) return;
    if (msg->message == WM_KEYDOWN && (int)msg->wParam == g_voiceVk && (msg->lParam & 0x40000000) == 0) {
        HWND fg = GetForegroundWindow();
        DWORD pid = 0;
        if (fg) GetWindowThreadProcessId(fg, &pid);
        if (pid != GetCurrentProcessId()) return;
        DWORD now = GetTickCount();
        if (g_lastTextInputTick && (now - g_lastTextInputTick) < 150u) return; // ignore while typing name / rebinding key
        LONG prev = InterlockedCompareExchange(&g_voiceMuted, 0, 0);
        LONG next = prev ? 0 : 1;
        InterlockedExchange(&g_voiceMuted, next);
        InterlockedExchange(&g_toastMutedState, next);
        InterlockedExchange(&g_toastStartTick, (LONG)now);
        logf("VOICE mute toggled -> %ld (key=0x%X, B2c-143)", next, g_voiceVk);
    }
}

static void voice_hud_ensure_tex(int idx) {
    if (!g_d3dDev) return;
    if (!g_spk[idx].texDirty && g_spk[idx].tex) return;
    BYTE bgra[64 * 64 * 4];
    if (g_spk[idx].hasCustom) memcpy(bgra, g_spk[idx].customBgra, sizeof(bgra));
    else voice_gen_crest(g_spk[idx].presetIdx, bgra);

    if (!g_spk[idx].tex) {
        if (FAILED(g_d3dDev->CreateTexture(64, 64, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED, &g_spk[idx].tex, NULL))) {
            return;
        }
    }
    D3DLOCKED_RECT lr;
    if (SUCCEEDED(g_spk[idx].tex->LockRect(0, &lr, NULL, 0))) {
        for (int y = 0; y < 64; y++) {
            memcpy((BYTE *)lr.pBits + y * lr.Pitch, bgra + y * 64 * 4, 64 * 4);
        }
        g_spk[idx].tex->UnlockRect(0);
    }
    g_spk[idx].texDirty = false;
}

static IDirect3DTexture9 *voice_hud_build_toast_tex(bool muted) {
    if (!g_d3dDev) return NULL;
    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR tok = 0;
    if (Gdiplus::GdiplusStartup(&tok, &gsi, NULL) != Gdiplus::Ok) return NULL;

    IDirect3DTexture9 *tex = NULL;
    {
        Gdiplus::Bitmap bmp(kToastW, kToastH, PixelFormat32bppARGB);
        Gdiplus::Graphics g(&bmp);
        g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintAntiAliasGridFit);
        g.Clear(Gdiplus::Color(0, 0, 0, 0));

        // Rounded pill background
        const float x = 2.0f, y = 2.0f, w = (float)(kToastW - 4), h = (float)(kToastH - 4), r = 12.0f;
        const float d = r * 2.0f;
        Gdiplus::GraphicsPath path;
        path.AddArc(x, y, d, d, 180.0f, 90.0f);
        path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
        path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
        path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
        path.CloseFigure();

        Gdiplus::SolidBrush bgBrush(Gdiplus::Color(225, 18, 16, 14));
        g.FillPath(&bgBrush, &path);
        Gdiplus::Pen borderPen(muted ? Gdiplus::Color(245, 239, 68, 68) : Gdiplus::Color(245, 74, 222, 128), 2.0f);
        g.DrawPath(&borderPen, &path);

        // Vector microphone icon on the right side
        const float ix = (float)(kToastW - 28);
        const float iy = (float)(kToastH / 2);
        Gdiplus::Color ic = muted ? Gdiplus::Color(255, 248, 113, 113) : Gdiplus::Color(255, 110, 231, 183);
        Gdiplus::SolidBrush icBrush(ic);
        Gdiplus::Pen icPen(ic, 2.2f);
        // Mic capsule
        Gdiplus::GraphicsPath cap;
        cap.AddArc(ix - 5.0f, iy - 13.0f, 10.0f, 10.0f, 180.0f, 180.0f);
        cap.AddArc(ix - 5.0f, iy - 4.0f, 10.0f, 10.0f, 0.0f, 180.0f);
        cap.CloseFigure();
        g.FillPath(&icBrush, &cap);
        // Cradle arc, stem, and base
        g.DrawArc(&icPen, ix - 9.0f, iy - 7.0f, 18.0f, 15.0f, 0.0f, 180.0f);
        g.DrawLine(&icPen, ix, iy + 8.0f, ix, iy + 13.0f);
        g.DrawLine(&icPen, ix - 6.0f, iy + 13.0f, ix + 6.0f, iy + 13.0f);
        if (muted) {
            Gdiplus::Pen slashPen(Gdiplus::Color(255, 239, 68, 68), 3.0f);
            slashPen.SetStartCap(Gdiplus::LineCapRound);
            slashPen.SetEndCap(Gdiplus::LineCapRound);
            g.DrawLine(&slashPen, ix - 11.0f, iy + 10.0f, ix + 11.0f, iy - 11.0f);
        }

        // Arabic label (escaped as \uXXXX for MSVC codepage safety)
        const wchar_t *label = muted
            ? L"\u0627\u0644\u0645\u064A\u0643\u0631\u0648\u0641\u0648\u0646: \u0645\u0643\u062A\u0648\u0645  [T]"
            : L"\u0627\u0644\u0645\u064A\u0643\u0631\u0648\u0641\u0648\u0646: \u0634\u063A\u0651\u0627\u0644  [T]";
        Gdiplus::Font font(L"Segoe UI", 14.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
        Gdiplus::SolidBrush txtBrush(muted ? Gdiplus::Color(255, 254, 226, 226) : Gdiplus::Color(255, 236, 253, 245));
        Gdiplus::StringFormat sf;
        sf.SetFormatFlags(Gdiplus::StringFormatFlagsDirectionRightToLeft);
        sf.SetAlignment(Gdiplus::StringAlignmentNear);
        sf.SetLineAlignment(Gdiplus::StringAlignmentCenter);
        Gdiplus::RectF tr(12.0f, 0.0f, (float)(kToastW - 56), (float)kToastH);
        g.DrawString(label, -1, &font, tr, &sf, &txtBrush);

        Gdiplus::BitmapData bd;
        Gdiplus::Rect rc(0, 0, kToastW, kToastH);
        if (bmp.LockBits(&rc, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &bd) == Gdiplus::Ok) {
            if (SUCCEEDED(g_d3dDev->CreateTexture(kToastW, kToastH, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED, &tex, NULL)) && tex) {
                D3DLOCKED_RECT lr;
                if (SUCCEEDED(tex->LockRect(0, &lr, NULL, 0))) {
                    for (int row = 0; row < kToastH; row++) {
                        memcpy((BYTE *)lr.pBits + row * lr.Pitch, (BYTE *)bd.Scan0 + row * bd.Stride, (size_t)kToastW * 4);
                    }
                    tex->UnlockRect(0);
                } else {
                    tex->Release();
                    tex = NULL;
                }
            }
            bmp.UnlockBits(&bd);
        }
    }
    Gdiplus::GdiplusShutdown(tok);
    return tex;
}

static void voice_hud_render() {
    if (!g_voiceEnabled || !g_d3dDev) return;
    DWORD now = GetTickCount();
    // Track text-input heartbeat from COOPC45F1C / COOPC39002 hooks
    DWORD beat = g_textInputHeartbeat;
    if (beat != g_prevTextBeat) { g_prevTextBeat = beat; g_lastTextInputTick = now; }

    float dt = g_hudLastTick ? ((float)(now - g_hudLastTick) * 0.001f) : 0.016f;
    g_hudLastTick = now;
    if (dt < 0.001f) dt = 0.001f;
    if (dt > 0.1f) dt = 0.1f;
    g_hudPhase += dt * 11.0f;

    voice_cs_ensure();
    int visIdx[4];
    int visCount = 0;
    EnterCriticalSection(&g_voiceCS);
    for (int i = 0; i < 4; i++) {
        VoiceSpeakerHud &s = g_spk[i];
        bool active = s.talking && (now - s.lastFrameTick) < 250u;
        if (active) s.holdTimer = 0.350f;
        else if (s.holdTimer > 0.0f) { s.holdTimer -= dt; if (s.holdTimer < 0.0f) s.holdTimer = 0.0f; }

        if (active || s.holdTimer > 0.0f) { s.vis += dt / 0.120f; if (s.vis > 1.0f) s.vis = 1.0f; }
        else { s.vis -= dt / 0.240f; if (s.vis < 0.0f) s.vis = 0.0f; }

        float atk = 1.0f - expf(-dt / 0.025f);
        float rel = 1.0f - expf(-dt / 0.110f);
        float tAmp = active ? s.rawAmp : 0.0f;
        s.envAmp += (tAmp - s.envAmp) * ((tAmp > s.envAmp) ? atk : rel);
        for (int b = 0; b < 8; b++) {
            float tb = active ? s.rawBands[b] : 0.0f;
            s.envBands[b] += (tb - s.envBands[b]) * ((tb > s.envBands[b]) ? atk : rel);
        }
        if (s.vis > 0.001f) visIdx[visCount++] = i;
    }
    DWORD toastStart = (DWORD)InterlockedCompareExchange(&g_toastStartTick, 0, 0);
    bool toastMuted = (InterlockedCompareExchange(&g_toastMutedState, 0, 0) != 0);
    float toastAlpha = 0.0f;
    if (toastStart != 0) {
        DWORD elapsed = now - toastStart;
        if (elapsed < 2200u) {
            float t = 1.0f;
            if (elapsed < 140u) t = (float)elapsed / 140.0f;
            else if (elapsed > 1890u) t = (float)(2200u - elapsed) / 310.0f;
            if (t < 0.0f) t = 0.0f;
            if (t > 1.0f) t = 1.0f;
            toastAlpha = t * t * (3.0f - 2.0f * t);
        }
    }

    if (visCount == 0 && toastAlpha <= 0.001f) {
        LeaveCriticalSection(&g_voiceCS);
        return; // completely hidden during silence (0 D3D9 overhead!)
    }

    IDirect3DSurface9 *rt = NULL;
    D3DSURFACE_DESC desc;
    memset(&desc, 0, sizeof(desc));
    if (FAILED(g_d3dDev->GetRenderTarget(0, &rt)) || !rt) { LeaveCriticalSection(&g_voiceCS); return; }
    rt->GetDesc(&desc);
    rt->Release();
    float W = (float)desc.Width;
    if (W < 200.0f) { LeaveCriticalSection(&g_voiceCS); return; }

    IDirect3DStateBlock9 *sb = NULL;
    if (FAILED(g_d3dDev->CreateStateBlock(D3DSBT_ALL, &sb)) || !sb) { LeaveCriticalSection(&g_voiceCS); return; }

    g_d3dDev->SetVertexShader(NULL);
    g_d3dDev->SetPixelShader(NULL);
    g_d3dDev->SetFVF(kHudFvf);
    g_d3dDev->SetRenderState(D3DRS_ZENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_ZWRITEENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_CULLMODE, D3DCULL_NONE);
    g_d3dDev->SetRenderState(D3DRS_LIGHTING, FALSE);
    g_d3dDev->SetRenderState(D3DRS_FOGENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_SCISSORTESTENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_SRGBWRITEENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_ALPHATESTENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_ALPHABLENDENABLE, TRUE);
    g_d3dDev->SetRenderState(D3DRS_SEPARATEALPHABLENDENABLE, FALSE);
    g_d3dDev->SetRenderState(D3DRS_SRCBLEND, D3DBLEND_SRCALPHA);
    g_d3dDev->SetRenderState(D3DRS_DESTBLEND, D3DBLEND_INVSRCALPHA);
    g_d3dDev->SetSamplerState(0, D3DSAMP_MINFILTER, D3DTEXF_LINEAR);
    g_d3dDev->SetSamplerState(0, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR);
    g_d3dDev->SetSamplerState(0, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP);
    g_d3dDev->SetSamplerState(0, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP);

    const float kPi = 3.14159265358979f;
    const float kR = 26.0f;           // 52px avatar diameter
    const float kCy = 24.0f + kR;     // 24px inset from top
    const int kSegs = 80;

    for (int pos = 0; pos < visCount; pos++) {
        int si = visIdx[pos];
        VoiceSpeakerHud &s = g_spk[si];
        float targetCx = (W - 24.0f - kR) - (float)pos * 94.0f; // right-to-left, 94px pitch
        if (s.smoothX <= 1.0f || fabsf(s.smoothX - targetCx) > 250.0f) s.smoothX = targetCx;
        else s.smoothX += (targetCx - s.smoothX) * (1.0f - expf(-dt * 14.0f));
        float cx = s.smoothX;

        float v = s.vis;
        float alphaF = v * v * (3.0f - 2.0f * v); // smoothstep fade
        DWORD a = (DWORD)(alphaF * 255.0f);
        if (a > 255) a = 255;
        DWORD colWhite = (a << 24) | 0x00FFFFFFu;
        DWORD colFeather = (((DWORD)(alphaF * 115.0f)) << 24) | 0x00FFFFFFu;
        DWORD colClear = 0x00FFFFFFu;

        // 1. Circular Avatar Quad
        voice_hud_ensure_tex(si);
        if (s.tex) {
            g_d3dDev->SetTexture(0, s.tex);
            g_d3dDev->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_MODULATE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
            HudVtx q[4] = {
                { cx - kR - 0.5f, kCy - kR - 0.5f, 0.0f, 1.0f, colWhite, 0.0f, 0.0f },
                { cx + kR - 0.5f, kCy - kR - 0.5f, 0.0f, 1.0f, colWhite, 1.0f, 0.0f },
                { cx - kR - 0.5f, kCy + kR - 0.5f, 0.0f, 1.0f, colWhite, 0.0f, 1.0f },
                { cx + kR - 0.5f, kCy + kR - 0.5f, 0.0f, 1.0f, colWhite, 1.0f, 1.0f },
            };
            g_d3dDev->DrawPrimitiveUP(D3DPT_TRIANGLESTRIP, 2, q, sizeof(HudVtx));
        }

        g_d3dDev->SetTexture(0, NULL);
        g_d3dDev->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_SELECTARG2);
        g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG2);

        // 2. Crisp White Inner Border Ring (R = 25.4..27.4 px)
        HudVtx ring[(kSegs + 1) * 2];
        for (int k = 0; k <= kSegs; k++) {
            float th = (float)k * (2.0f * kPi / (float)kSegs);
            float ct = cosf(th), st = sinf(th);
            ring[k * 2 + 0] = { cx + ct * 25.4f, kCy + st * 25.4f, 0.0f, 1.0f, colWhite, 0, 0 };
            ring[k * 2 + 1] = { cx + ct * 27.4f, kCy + st * 27.4f, 0.0f, 1.0f, colWhite, 0, 0 };
        }
        g_d3dDev->DrawPrimitiveUP(D3DPT_TRIANGLESTRIP, kSegs * 2, ring, sizeof(HudVtx));

        // 3. Dynamic Sharp White Radial Waveform Spikes + Soft Outer Feather
        if (s.envAmp > 0.005f) {
            HudVtx spikes[(kSegs + 1) * 2];
            HudVtx feather[(kSegs + 1) * 2];
            for (int k = 0; k <= kSegs; k++) {
                int kk = k % kSegs;
                float th = (float)kk * (2.0f * kPi / (float)kSegs);
                float ct = cosf(th), st = sinf(th);
                // Symmetric 8-band mapping around circle
                float sym = fabsf(th - kPi) / kPi; // 0..1
                float bf = sym * 7.0f;
                int b0 = (int)bf; if (b0 > 6) b0 = 6;
                float frac = bf - (float)b0;
                float bandVal = s.envBands[b0] * (1.0f - frac) + s.envBands[b0 + 1] * frac;
                float lobe = 0.5f + 0.5f * cosf((float)kk * (2.0f * kPi * 16.0f / (float)kSegs) + g_hudPhase * ((si & 1) ? -1.0f : 1.0f));
                float sharp = lobe * lobe * lobe;
                float spikeLen = bandVal * (0.35f + 0.65f * sharp) * s.envAmp * 15.0f;
                float rIn = 26.8f;
                float rOut = 27.4f + spikeLen;
                spikes[k * 2 + 0]  = { cx + ct * rIn,  kCy + st * rIn,  0.0f, 1.0f, colWhite, 0, 0 };
                spikes[k * 2 + 1]  = { cx + ct * rOut, kCy + st * rOut, 0.0f, 1.0f, colWhite, 0, 0 };
                feather[k * 2 + 0] = { cx + ct * rOut, kCy + st * rOut, 0.0f, 1.0f, colFeather, 0, 0 };
                feather[k * 2 + 1] = { cx + ct * (rOut + 2.0f), kCy + st * (rOut + 2.0f), 0.0f, 1.0f, colClear, 0, 0 };
            }
            g_d3dDev->DrawPrimitiveUP(D3DPT_TRIANGLESTRIP, kSegs * 2, spikes, sizeof(HudVtx));
            g_d3dDev->DrawPrimitiveUP(D3DPT_TRIANGLESTRIP, kSegs * 2, feather, sizeof(HudVtx));
        }
    }

    // 4. Arabic Mute / Unmute Toast Notification (triggered by T key)
    if (toastAlpha > 0.001f) {
        IDirect3DTexture9 *&ttex = toastMuted ? g_toastTexMuted : g_toastTexOn;
        if (!ttex) ttex = voice_hud_build_toast_tex(toastMuted);
        if (ttex) {
            g_d3dDev->SetTexture(0, ttex);
            g_d3dDev->SetTextureStageState(0, D3DTSS_COLOROP, D3DTOP_MODULATE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_COLORARG1, D3DTA_TEXTURE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_COLORARG2, D3DTA_DIFFUSE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAOP, D3DTOP_MODULATE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE);
            g_d3dDev->SetTextureStageState(0, D3DTSS_ALPHAARG2, D3DTA_DIFFUSE);
            float tx = W - 24.0f - (float)kToastW;
            float ty = 96.0f + (1.0f - toastAlpha) * 6.0f;
            DWORD ta = (DWORD)(toastAlpha * 255.0f);
            if (ta > 255) ta = 255;
            DWORD tcol = (ta << 24) | 0x00FFFFFFu;
            HudVtx tq[4] = {
                { tx - 0.5f, ty - 0.5f, 0.0f, 1.0f, tcol, 0.0f, 0.0f },
                { tx + (float)kToastW - 0.5f, ty - 0.5f, 0.0f, 1.0f, tcol, 1.0f, 0.0f },
                { tx - 0.5f, ty + (float)kToastH - 0.5f, 0.0f, 1.0f, tcol, 0.0f, 1.0f },
                { tx + (float)kToastW - 0.5f, ty + (float)kToastH - 0.5f, 0.0f, 1.0f, tcol, 1.0f, 1.0f },
            };
            g_d3dDev->DrawPrimitiveUP(D3DPT_TRIANGLESTRIP, 2, tq, sizeof(HudVtx));
        }
    }

    sb->Apply();
    sb->Release();
    LeaveCriticalSection(&g_voiceCS);
}
