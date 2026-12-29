#pragma once
// xlive_peers.h - B2c-142: 4-Player Co-op, Save-Profile Preservation,
// RoomCode Crypto (CNG SHA-256 + AES-256-GCM), Single-Port UDP Mux (XWMX/XWPN),
// Free RFC 5389 STUN + ntfy.sh WinHTTP Signaling (100% Free, Zero Credit Card).
//
// Included by xlivelite.cpp after PeerSlot / g_peerCS / logf / fmt_ip / disable_udp_connreset.

#include <stdint.h>

// ---------------------------------------------------------------------------
// Stride-4 collision-free port map (supports up to 4 same-PC instances AND
// 4 separate LAN PCs all on identical slot 0 ports 3074/3078/3084/3099/3520).
// ---------------------------------------------------------------------------
static inline unsigned xlp_slot_from_port(WORD port) {
    return (port >= 3074) ? (unsigned)((port - 3074) & 3) : 0u;
}
static inline WORD xlp_bonfire_port(WORD listenPort) {
    return (WORD)(3520 + xlp_slot_from_port(listenPort));
}
static inline WORD xlp_voice_port(WORD listenPort) {
    return (WORD)(3524 + xlp_slot_from_port(listenPort));
}
static inline WORD xlp_disc_port(WORD baseDiscPort, int slot) {
    return (WORD)(baseDiscPort - (slot & 3));
}
static inline unsigned xlp_sess_port_map(unsigned req, unsigned off) {
    off &= 3u;
    if (req == 10010) return 3084u + off;
    if (req == 10012) return 3088u + off;
    if (req == 10013) return 3092u + off;
    if (req >= 6000 && req < 6100 && req != 6004) return 3100u + (req - 6000u) * 4u + off;
    return 0;
}
static inline unsigned xlp_sess_port_unmap(unsigned actual) {
    if (actual >= 3084 && actual <= 3087) return 10010;
    if (actual >= 3088 && actual <= 3091) return 10012;
    if (actual >= 3092 && actual <= 3095) return 10013;
    if (actual >= 3100 && actual <= 3499) {
        unsigned r = 6000u + (actual - 3100u) / 4u;
        return (r == 6004u) ? 0u : r;
    }
    return 0;
}
static inline int xlp_sender_slot_from_port(unsigned rawPort) {
    if (rawPort >= 3074 && rawPort <= 3077) return (int)(rawPort - 3074);
    if (rawPort >= 3078 && rawPort <= 3081) return (int)(rawPort - 3078);
    if (rawPort >= 3084 && rawPort <= 3095) return (int)((rawPort - 3084) & 3);
    if (rawPort >= 3100 && rawPort <= 3499) return (int)((rawPort - 3100) & 3);
    return -1;
}

// ---------------------------------------------------------------------------
// Base64URL helpers (no padding, RFC 4648 §5)
// ---------------------------------------------------------------------------
static const char kB64UrlTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static int xlp_b64url_encode(const BYTE *in, int inLen, char *out, int outCap) {
    int j = 0;
    for (int i = 0; i < inLen; i += 3) {
        DWORD v = (DWORD)in[i] << 16;
        if (i + 1 < inLen) v |= (DWORD)in[i + 1] << 8;
        if (i + 2 < inLen) v |= (DWORD)in[i + 2];
        if (j + 2 >= outCap) return 0;
        out[j++] = kB64UrlTbl[(v >> 18) & 63];
        out[j++] = kB64UrlTbl[(v >> 12) & 63];
        if (i + 1 < inLen) { if (j + 1 >= outCap) return 0; out[j++] = kB64UrlTbl[(v >> 6) & 63]; }
        if (i + 2 < inLen) { if (j + 1 >= outCap) return 0; out[j++] = kB64UrlTbl[v & 63]; }
    }
    if (j < outCap) out[j] = 0;
    return j;
}
static int xlp_b64url_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}
static int xlp_b64url_decode(const char *in, int inLen, BYTE *out, int outCap) {
    int val = 0, valb = -8, j = 0;
    for (int i = 0; i < inLen; i++) {
        char c = in[i];
        if (c == '=') break;
        int d = xlp_b64url_val(c);
        if (d < 0) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            if (j >= outCap) return -1;
            out[j++] = (BYTE)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    return j;
}

// ---------------------------------------------------------------------------
// Name sanitization (prevents DLTaggedTextProcessor #/tag DL_PANIC - B2c-140)
// ---------------------------------------------------------------------------
static inline bool xlp_is_safe_name_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-';
}
static inline void xlp_sanitize_name(char *s, size_t maxChars) {
    for (size_t i = 0; i < maxChars && s[i]; i++) {
        if (!xlp_is_safe_name_char((unsigned char)s[i])) s[i] = '_';
    }
    s[maxChars] = 0;
}

// ---------------------------------------------------------------------------
// RoomCode Normalization & CNG Cryptography (SHA-256 + AES-256-GCM)
// ---------------------------------------------------------------------------
static char g_roomCode[64] = "";
static char g_roomTopic[64] = "";
static BYTE g_beaconKey[32] = {0};
static BYTE g_muxMacKey[32] = {0};
static bool g_roomCryptoReady = false;
static bool g_wanEnabled = true;
static char g_signalUrl[256] = "https://ntfy.sh";

static bool xlp_sha256(const BYTE *data, DWORD len, BYTE out[32]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) == 0) {
            if (BCryptHashData(hHash, (PUCHAR)data, len, 0) == 0 &&
                BCryptFinishHash(hHash, out, 32, 0) == 0) {
                ok = true;
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static bool xlp_sha256_prefixed(const char *prefix, const BYTE *data, DWORD len, BYTE out[32]) {
    DWORD plen = (DWORD)strlen(prefix);
    BYTE buf[320];
    if (plen + len > sizeof(buf)) return false;
    memcpy(buf, prefix, plen);
    if (len) memcpy(buf + plen, data, len);
    return xlp_sha256(buf, plen + len, out);
}

static void xlp_normalize_room_code(const char *raw, char out[64]) {
    size_t j = 0;
    for (size_t i = 0; raw && raw[i] && j + 1 < 64; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
        out[j++] = (char)c;
    }
    out[j] = 0;
}

static bool xlp_derive_room_keys(const char *rawCode, ULONGLONG *outNonce, XNKEY *outKey) {
    char norm[64];
    xlp_normalize_room_code(rawCode, norm);
    if (!norm[0]) {
        g_roomTopic[0] = 0;
        g_roomCryptoReady = false;
        return false;
    }
    BYTE master[32], topicH[32], nonceH[32];
    if (!xlp_sha256_prefixed("DSPTDE-COOP-V1:", (const BYTE *)norm, (DWORD)strlen(norm), master)) return false;
    if (!xlp_sha256_prefixed("TOPIC:", master, 32, topicH)) return false;
    if (!xlp_sha256_prefixed("NONCE:", master, 32, nonceH)) return false;
    if (!xlp_sha256_prefixed("BEACON:", master, 32, g_beaconKey)) return false;
    if (!xlp_sha256_prefixed("MUX:", master, 32, g_muxMacKey)) return false;

    static const char kHex[] = "0123456789abcdef";
    strcpy(g_roomTopic, "dsptde-");
    for (int i = 0; i < 16; i++) {
        g_roomTopic[7 + i * 2]     = kHex[(topicH[i] >> 4) & 0xF];
        g_roomTopic[7 + i * 2 + 1] = kHex[topicH[i] & 0xF];
    }
    g_roomTopic[7 + 32] = 0;

    ULONGLONG n = 0;
    memcpy(&n, nonceH, 8);
    if (n == 0) n = 0x1122334455667788ULL;
    if (outNonce) *outNonce = n;
    if (outKey) {
        for (int i = 0; i < 16; i++) outKey->ab[i] = (BYTE)((n >> ((i % 8) * 8)) & 0xFF);
    }
    g_roomCryptoReady = true;
    return true;
}

static bool xlp_gcm_encrypt(const BYTE *plain, DWORD plainLen, BYTE ivOut[12], BYTE *cipherOut, BYTE tagOut[16]) {
    if (!g_roomCryptoReady) return false;
    if (BCryptGenRandom(NULL, ivOut, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return false;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) {
        if (BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0 &&
            BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, g_beaconKey, 32, 0) == 0) {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
            BCRYPT_INIT_AUTH_MODE_INFO(info);
            info.pbNonce = ivOut;
            info.cbNonce = 12;
            info.pbTag   = tagOut;
            info.cbTag   = 16;
            ULONG outLen = 0;
            if (BCryptEncrypt(hKey, (PUCHAR)plain, plainLen, &info, NULL, 0, cipherOut, plainLen, &outLen, 0) == 0 && outLen == plainLen) {
                ok = true;
            }
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static bool xlp_gcm_decrypt(const BYTE iv[12], const BYTE *cipher, DWORD cipherLen, const BYTE tag[16], BYTE *plainOut) {
    if (!g_roomCryptoReady) return false;
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) {
        if (BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == 0 &&
            BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, g_beaconKey, 32, 0) == 0) {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
            BCRYPT_INIT_AUTH_MODE_INFO(info);
            info.pbNonce = (PUCHAR)iv;
            info.cbNonce = 12;
            info.pbTag   = (PUCHAR)tag;
            info.cbTag   = 16;
            ULONG outLen = 0;
            if (BCryptDecrypt(hKey, (PUCHAR)cipher, cipherLen, &info, NULL, 0, plainOut, cipherLen, &outLen, 0) == 0 && outLen == cipherLen) {
                ok = true;
            }
            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

// Fast keyed 64-bit packet MAC (SipHash-style ARX keyed by g_muxMacKey - ~20ns/pkt)
static uint64_t xlp_pkt_mac8(const BYTE *data, size_t len) {
    uint64_t k0 = 0x736f6d6570736575ULL, k1 = 0x646f72616e646f6dULL;
    if (g_roomCryptoReady) {
        memcpy(&k0, g_muxMacKey, 8);
        memcpy(&k1, g_muxMacKey + 8, 8);
    }
    uint64_t h = k0 ^ 0xCBF29CE484222325ULL ^ (uint64_t)len;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x00000100000001B3ULL;
        h = (h << 13) | (h >> 51);
        h ^= k1;
    }
    h ^= h >> 33; h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33; h *= 0xC4CEB9FE1A85EC53ULL;
    h ^= h >> 33;
    return h;
}

// ---------------------------------------------------------------------------
// Save-Profile Preservation Scanner (Documents\NBGI\DarkSouls\*\DRAKS0005.sl2)
// ---------------------------------------------------------------------------
static HANDLE g_profileMutex = NULL;

struct XlpSaveCand {
    char name[16];
    ULONGLONG mtime;
};

static bool xlp_find_existing_save_profile(char outName[16]) {
    WCHAR docsW[MAX_PATH] = {0};
    if (SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, SHGFP_TYPE_CURRENT, docsW) != S_OK || !docsW[0]) {
        return false;
    }
    const WCHAR *subs[2] = { L"\\NBGI\\DarkSouls", L"\\NBGI\\DarkSoul" };
    WCHAR baseW[MAX_PATH] = {0};
    bool foundBase = false;
    for (int i = 0; i < 2; i++) {
        _snwprintf_s(baseW, MAX_PATH, _TRUNCATE, L"%s%s", docsW, subs[i]);
        DWORD attr = GetFileAttributesW(baseW);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
            foundBase = true;
            break;
        }
    }
    if (!foundBase) return false;

    WCHAR patternW[MAX_PATH];
    _snwprintf_s(patternW, MAX_PATH, _TRUNCATE, L"%s\\*", baseW);
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(patternW, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return false;

    XlpSaveCand cands[64];
    int nCands = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        size_t wlen = wcslen(fd.cFileName);
        if (wlen == 0 || wlen > 15) continue;
        bool safe = true;
        char ascii[16];
        for (size_t k = 0; k < wlen; k++) {
            WCHAR wc = fd.cFileName[k];
            if (wc > 127 || !xlp_is_safe_name_char((unsigned char)wc)) { safe = false; break; }
            ascii[k] = (char)wc;
        }
        if (!safe) continue;
        ascii[wlen] = 0;

        WCHAR sl2W[MAX_PATH];
        _snwprintf_s(sl2W, MAX_PATH, _TRUNCATE, L"%s\\%s\\DRAKS0005.sl2", baseW, fd.cFileName);
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (!GetFileAttributesExW(sl2W, GetFileExInfoStandard, &fad)) continue;
        ULONGLONG sz = ((ULONGLONG)fad.nFileSizeHigh << 32) | (ULONGLONG)fad.nFileSizeLow;
        if (sz == 0) continue;
        ULONGLONG mt = ((ULONGLONG)fad.ftLastWriteTime.dwHighDateTime << 32) | (ULONGLONG)fad.ftLastWriteTime.dwLowDateTime;

        if (nCands < 64) {
            strcpy(cands[nCands].name, ascii);
            cands[nCands].mtime = mt;
            nCands++;
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    if (nCands == 0) return false;
    // Sort descending by last write time (most recently played first)
    for (int i = 0; i < nCands - 1; i++) {
        for (int j = i + 1; j < nCands; j++) {
            if (cands[j].mtime > cands[i].mtime) {
                XlpSaveCand tmp = cands[i];
                cands[i] = cands[j];
                cands[j] = tmp;
            }
        }
    }
    for (int i = 0; i < nCands; i++) {
        char mname[64];
        _snprintf_s(mname, sizeof(mname), _TRUNCATE, "Local\\xlivelite_profile_%s", cands[i].name);
        HANDLE h = CreateMutexA(NULL, FALSE, mname);
        if (h && GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(h);
            continue;
        }
        g_profileMutex = h;
        strcpy(outName, cands[i].name);
        return true;
    }
    return false;
}

static void xlp_claim_profile_mutex(const char *name) {
    if (g_profileMutex) return;
    char mname[64];
    _snprintf_s(mname, sizeof(mname), _TRUNCATE, "Local\\xlivelite_profile_%s", name);
    g_profileMutex = CreateMutexA(NULL, FALSE, mname);
}

// ---------------------------------------------------------------------------
// Per-Socket WAN RX Ring Buffer (fed by g_wanThread, read by XSocketRecvFrom)
// ---------------------------------------------------------------------------
static const int XLP_WAN_RX_SLOTS = 64;
static const int XLP_WAN_RX_MAXLEN = 1500;
struct WanRxPkt {
    IN_ADDR fromVirtualIna;
    WORD    fromPortHost;
    WORD    len;
    BYTE    data[XLP_WAN_RX_MAXLEN];
};
struct WanSockQueue {
    SOCKET      s;
    unsigned    rolePort;
    WSAEVENT    hEvent;
    LONG        head, tail;
    WanRxPkt    ring[XLP_WAN_RX_SLOTS];
};
static CRITICAL_SECTION g_wanRxCS;
static volatile LONG g_wanRxCSInit = 0;
static WanSockQueue g_wanSockQ[16];  // up to 16 bound game UDP sockets
static void wan_rx_cs_ensure() {
    if (g_wanRxCSInit != 2) {
        if (InterlockedCompareExchange(&g_wanRxCSInit, 1, 0) == 0) {
            InitializeCriticalSection(&g_wanRxCS);
            InterlockedExchange(&g_wanRxCSInit, 2);
        } else {
            while (g_wanRxCSInit != 2) Sleep(0);
        }
    }
}
static void wan_sockq_bind(SOCKET s, unsigned rolePort) {
    if (!rolePort) return;
    wan_rx_cs_ensure();
    EnterCriticalSection(&g_wanRxCS);
    int empty = -1;
    for (int i = 0; i < 16; i++) {
        if (g_wanSockQ[i].rolePort && g_wanSockQ[i].s == s) {
            g_wanSockQ[i].rolePort = rolePort;
            LeaveCriticalSection(&g_wanRxCS);
            return;
        }
        if (empty < 0 && g_wanSockQ[i].rolePort == 0) empty = i;
    }
    if (empty >= 0) {
        g_wanSockQ[empty].s = s;
        g_wanSockQ[empty].rolePort = rolePort;
        g_wanSockQ[empty].hEvent = NULL;
        g_wanSockQ[empty].head = 0;
        g_wanSockQ[empty].tail = 0;
    }
    LeaveCriticalSection(&g_wanRxCS);
}
static void wan_sockq_set_event(SOCKET s, WSAEVENT ev) {
    wan_rx_cs_ensure();
    EnterCriticalSection(&g_wanRxCS);
    for (int i = 0; i < 16; i++) {
        if (g_wanSockQ[i].rolePort && g_wanSockQ[i].s == s) {
            g_wanSockQ[i].hEvent = ev;
            break;
        }
    }
    LeaveCriticalSection(&g_wanRxCS);
}
static void wan_sockq_remove(SOCKET s) {
    wan_rx_cs_ensure();
    EnterCriticalSection(&g_wanRxCS);
    for (int i = 0; i < 16; i++) {
        if (g_wanSockQ[i].rolePort && g_wanSockQ[i].s == s) {
            g_wanSockQ[i].s = 0;
            g_wanSockQ[i].rolePort = 0;
            g_wanSockQ[i].hEvent = NULL;
            g_wanSockQ[i].head = 0;
            g_wanSockQ[i].tail = 0;
        }
    }
    LeaveCriticalSection(&g_wanRxCS);
}
static bool wan_sockq_push_by_port(WORD dstChan, IN_ADDR fromVirt, WORD srcChan, const BYTE *data, int len) {
    if (len <= 0 || len > XLP_WAN_RX_MAXLEN) return false;
    wan_rx_cs_ensure();
    WSAEVENT evToSet = NULL;
    bool pushed = false;
    EnterCriticalSection(&g_wanRxCS);
    for (int i = 0; i < 16; i++) {
        if (g_wanSockQ[i].rolePort == (unsigned)dstChan) {
            LONG h = g_wanSockQ[i].head;
            LONG t = g_wanSockQ[i].tail;
            if ((h - t) < XLP_WAN_RX_SLOTS) {
                WanRxPkt &slot = g_wanSockQ[i].ring[h & (XLP_WAN_RX_SLOTS - 1)];
                slot.fromVirtualIna = fromVirt;
                slot.fromPortHost = srcChan;
                slot.len = (WORD)len;
                memcpy(slot.data, data, len);
                g_wanSockQ[i].head = h + 1;
                evToSet = g_wanSockQ[i].hEvent;
                pushed = true;
            }
            break;
        }
    }
    LeaveCriticalSection(&g_wanRxCS);
    if (evToSet && evToSet != INVALID_HANDLE_VALUE) WSASetEvent(evToSet);
    return pushed;
}
static int wan_sockq_pop(SOCKET s, char *buf, int cap, sockaddr *from, int *fromlen) {
    wan_rx_cs_ensure();
    int r = -1;
    EnterCriticalSection(&g_wanRxCS);
    for (int i = 0; i < 16; i++) {
        if (g_wanSockQ[i].rolePort && g_wanSockQ[i].s == s) {
            LONG t = g_wanSockQ[i].tail;
            LONG h = g_wanSockQ[i].head;
            if (t < h) {
                WanRxPkt &slot = g_wanSockQ[i].ring[t & (XLP_WAN_RX_SLOTS - 1)];
                int copyLen = (slot.len <= cap) ? slot.len : cap;
                memcpy(buf, slot.data, copyLen);
                if (from && fromlen && *fromlen >= (int)sizeof(sockaddr_in)) {
                    sockaddr_in *sin = (sockaddr_in *)from;
                    memset(sin, 0, sizeof(*sin));
                    sin->sin_family = AF_INET;
                    sin->sin_addr = slot.fromVirtualIna;
                    sin->sin_port = htons(slot.fromPortHost);
                    *fromlen = (int)sizeof(sockaddr_in);
                }
                g_wanSockQ[i].tail = t + 1;
                r = copyLen;
            }
            break;
        }
    }
    LeaveCriticalSection(&g_wanRxCS);
    return r;
}

// BonfireSync WAN RX queue (dstChan 0xBF01)
struct WanAuxPkt {
    IN_ADDR fromVirtualIna;
    WORD    len;
    BYTE    data[64];
};
static WanAuxPkt g_bfWanQ[16];
static LONG g_bfWanHead = 0, g_bfWanTail = 0;
static void wan_bf_push(IN_ADDR fromVirt, const BYTE *data, int len) {
    if (len <= 0 || len > 64) return;
    wan_rx_cs_ensure();
    EnterCriticalSection(&g_wanRxCS);
    if ((g_bfWanHead - g_bfWanTail) < 16) {
        WanAuxPkt &p = g_bfWanQ[g_bfWanHead & 15];
        p.fromVirtualIna = fromVirt;
        p.len = (WORD)len;
        memcpy(p.data, data, len);
        g_bfWanHead++;
    }
    LeaveCriticalSection(&g_wanRxCS);
}
static int wan_bf_pop(BYTE *out, int cap, IN_ADDR *fromVirtOut) {
    wan_rx_cs_ensure();
    int r = 0;
    EnterCriticalSection(&g_wanRxCS);
    if (g_bfWanTail < g_bfWanHead) {
        WanAuxPkt &p = g_bfWanQ[g_bfWanTail & 15];
        int n = (p.len <= cap) ? p.len : cap;
        memcpy(out, p.data, n);
        if (fromVirtOut) *fromVirtOut = p.fromVirtualIna;
        g_bfWanTail++;
        r = n;
    }
    LeaveCriticalSection(&g_wanRxCS);
    return r;
}

// ---------------------------------------------------------------------------
// XWMX / XWPN Wire Protocol & STUN State
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct XwmxHdr {
    char     magic[4];   // "XWMX" or "XWPN"
    BYTE     ver;        // 1
    BYTE     flags;      // 0=data/punch, 1=punch_ack
    WORD     dstChan;    // logical game port or 0xBF01/0xAC01/0xAV01
    WORD     srcChan;    // sender logical port
    WORD     senderTag;  // low 16 bits of sender nodeId
    uint64_t mac8;       // keyed MAC over bytes [0..11] + payload
};
struct WanBeaconPlain {
    BYTE      ver;          // 1
    BYTE      natType;      // 0=unknown, 1=cone, 2=symmetric
    WORD      wanLocalPort; // local UDP port of g_wanSock
    ULONGLONG nodeId;
    ULONGLONG xuid;
    DWORD     pubIp;        // net order
    WORD      pubPort;      // host order
    WORD      lanPort;      // sender g_listenPort (3074..3077)
    DWORD     lanIp;        // net order
    DWORD     tsUtc;        // Unix timestamp (seconds)
    DWORD     seq;
    char      name[16];     // sanitized
};
#pragma pack(pop)
static_assert(sizeof(XwmxHdr) == 20, "XwmxHdr size mismatch");
static_assert(sizeof(WanBeaconPlain) == 56, "WanBeaconPlain size mismatch");

static const WORD XLP_CHAN_BONFIRE = 0xBF01;
static const WORD XLP_CHAN_VOICE   = 0xAC01;
static const WORD XLP_CHAN_AVATAR  = 0xAE01;  // avatar chunk channel

static SOCKET        g_wanSock = INVALID_SOCKET;
static WORD          g_wanLocalPort = 0;
static volatile LONG g_wanStop = 0;
static HANDLE        g_wanThread = NULL;
static HANDLE        g_wanSigThread = NULL;
static HANDLE        g_wanPubThread = NULL;
static ULONGLONG     g_myNodeId = 0;

static volatile LONG g_wanPubIpNet = 0;
static volatile LONG g_wanPubPortHost = 0;
static volatile LONG g_wanNatType = 0; // 0=unknown, 1=cone, 2=symmetric
static volatile LONG g_wanNeedPublish = 0;
static DWORD         g_stunPortCF = 0, g_stunPortG = 0;
static BYTE          g_stunTxCF[12], g_stunTxG[12];

// Forward callback implemented in xlive_voice_hud.h (wired in xlivelite.cpp)
static void voice_on_raw_packet(const BYTE *data, int len, IN_ADDR fromVirt);

// Forward hooks implemented in xlivelite.cpp for peer table operations
static bool xlp_peer_find_by_node_or_addr(ULONGLONG nodeId, const sockaddr_in &from, int *outIdx, IN_ADDR *outVirt);
static void xlp_peer_on_wan_beacon(const WanBeaconPlain &b);
static void xlp_peer_on_wan_punch(ULONGLONG senderTagMatch, const sockaddr_in &from, bool isAck, IN_ADDR *outVirt, int *outIdx);
static int  xlp_wan_collect_targets(sockaddr_in outAddrs[MAX_PEERS], sockaddr_in outLanAddrs[MAX_PEERS], bool outPunched[MAX_PEERS], DWORD outLastPunch[MAX_PEERS], int outCountLimit);
static void xlp_wan_mark_punch_sent(int idx, DWORD nowTick);

static void xlp_stun_send_binding(SOCKET s, const char *host, WORD port, BYTE outTx[12]) {
    addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    char pStr[16];
    _snprintf_s(pStr, sizeof(pStr), _TRUNCATE, "%u", (unsigned)port);
    if (getaddrinfo(host, pStr, &hints, &res) != 0 || !res) return;
    BYTE req[20];
    memset(req, 0, sizeof(req));
    req[0] = 0x00; req[1] = 0x01; // Binding Request
    req[2] = 0x00; req[3] = 0x00; // length = 0
    req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42; // RFC 5389 magic cookie
    BCryptGenRandom(NULL, outTx, 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    memcpy(req + 8, outTx, 12);
    sendto(s, (const char *)req, 20, 0, res->ai_addr, (int)res->ai_addrlen);
    freeaddrinfo(res);
}

static bool xlp_stun_parse_resp(const BYTE *buf, int len, const BYTE tx[12], DWORD *outIpNet, WORD *outPortHost) {
    if (len < 20) return false;
    if (buf[0] != 0x01 || buf[1] != 0x01) return false; // Binding Success Response
    if (buf[4] != 0x21 || buf[5] != 0x12 || buf[6] != 0xA4 || buf[7] != 0x42) return false;
    if (memcmp(buf + 8, tx, 12) != 0) return false;
    int msgLen = ((int)buf[2] << 8) | buf[3];
    if (20 + msgLen > len) msgLen = len - 20;
    int pos = 20;
    while (pos + 4 <= 20 + msgLen) {
        WORD attrType = (WORD)(((WORD)buf[pos] << 8) | buf[pos + 1]);
        WORD attrLen  = (WORD)(((WORD)buf[pos + 2] << 8) | buf[pos + 3]);
        pos += 4;
        if (pos + attrLen > 20 + msgLen) break;
        if ((attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8 && buf[pos + 1] == 0x01) {
            WORD rawPort = (WORD)(((WORD)buf[pos + 2] << 8) | buf[pos + 3]);
            DWORD rawIp = 0;
            memcpy(&rawIp, buf + pos + 4, 4);
            if (attrType == 0x0020) { // XOR-MAPPED-ADDRESS
                rawPort ^= 0x2112;
                DWORD cookieNet = htonl(0x2112A442u);
                rawIp ^= cookieNet;
            }
            *outPortHost = rawPort;
            *outIpNet = rawIp;
            return true;
        }
        pos += (attrLen + 3) & ~3;
    }
    return false;
}

static bool wan_send_mux_raw(const sockaddr_in &dst, WORD dstChan, WORD srcChan, const void *buf, int len) {
    if (g_wanSock == INVALID_SOCKET || !g_roomCryptoReady || len < 0 || len > XLP_WAN_RX_MAXLEN) return false;
    BYTE pkt[sizeof(XwmxHdr) + XLP_WAN_RX_MAXLEN];
    XwmxHdr *h = (XwmxHdr *)pkt;
    memcpy(h->magic, "XWMX", 4);
    h->ver = 1;
    h->flags = 0;
    h->dstChan = dstChan;
    h->srcChan = srcChan;
    h->senderTag = (WORD)(g_myNodeId & 0xFFFFu);
    h->mac8 = 0;
    if (len > 0) memcpy(pkt + sizeof(XwmxHdr), buf, len);
    // Compute MAC over header[0..11] + payload
    BYTE macBuf[12 + XLP_WAN_RX_MAXLEN];
    memcpy(macBuf, pkt, 12);
    if (len > 0) memcpy(macBuf + 12, buf, len);
    h->mac8 = xlp_pkt_mac8(macBuf, 12 + (size_t)len);
    int r = sendto(g_wanSock, (const char *)pkt, (int)sizeof(XwmxHdr) + len, 0, (const sockaddr *)&dst, sizeof(dst));
    return r > 0;
}

static void wan_send_punch(const sockaddr_in &dst, BYTE flags) {
    if (g_wanSock == INVALID_SOCKET || !g_roomCryptoReady) return;
    XwmxHdr h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, "XWPN", 4);
    h.ver = 1;
    h.flags = flags;
    h.senderTag = (WORD)(g_myNodeId & 0xFFFFu);
    h.mac8 = xlp_pkt_mac8((const BYTE *)&h, 12);
    sendto(g_wanSock, (const char *)&h, (int)sizeof(h), 0, (const sockaddr *)&dst, sizeof(dst));
}

static DWORD WINAPI xlp_wan_udp_thread(LPVOID) {
    DWORD lastStunTick = 0;
    logf("WAN UDP mux started localPort=%u topic=%s (B2c-142)", (unsigned)g_wanLocalPort, g_roomTopic);
    while (!InterlockedCompareExchange(&g_wanStop, 0, 0)) {
        DWORD now = GetTickCount();
        if (lastStunTick == 0 || (now - lastStunTick) >= 15000u) {
            xlp_stun_send_binding(g_wanSock, "stun.cloudflare.com", 3478, g_stunTxCF);
            xlp_stun_send_binding(g_wanSock, "stun1.l.google.com", 19302, g_stunTxG);
            lastStunTick = now;
        }
        // Hole-punch / keepalive for all WAN peers
        sockaddr_in targets[MAX_PEERS], lanTargets[MAX_PEERS];
        bool punched[MAX_PEERS];
        DWORD lastPunch[MAX_PEERS];
        int cnt = xlp_wan_collect_targets(targets, lanTargets, punched, lastPunch, MAX_PEERS);
        for (int i = 0; i < cnt; i++) {
            DWORD interval = punched[i] ? 8000u : 250u;
            if (lastPunch[i] == 0 || (now - lastPunch[i]) >= interval) {
                if (targets[i].sin_addr.s_addr != 0 && targets[i].sin_port != 0)
                    wan_send_punch(targets[i], 0);
                if (!punched[i] && lanTargets[i].sin_addr.s_addr != 0 && lanTargets[i].sin_port != 0)
                    wan_send_punch(lanTargets[i], 0); // LAN hairpin fallback
                xlp_wan_mark_punch_sent(i, now);
            }
        }
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(g_wanSock, &rfds);
        timeval tv = {0, 80000};
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0 || !FD_ISSET(g_wanSock, &rfds)) continue;

        BYTE buf[sizeof(XwmxHdr) + XLP_WAN_RX_MAXLEN];
        for (int burst = 0; burst < 64; burst++) {
            sockaddr_in from;
            int flen = sizeof(from);
            int r = recvfrom(g_wanSock, (char *)buf, sizeof(buf), 0, (sockaddr *)&from, &flen);
            if (r <= 0) {
                if (WSAGetLastError() == WSAECONNRESET) continue;
                break;
            }
            // 1. Check RFC 5389 STUN response
            if (r >= 20 && (buf[0] & 0xC0) == 0 && buf[4] == 0x21 && buf[5] == 0x12 && buf[6] == 0xA4 && buf[7] == 0x42) {
                DWORD ipN = 0; WORD pH = 0;
                if (xlp_stun_parse_resp(buf, r, g_stunTxCF, &ipN, &pH)) {
                    DWORD oldIp = (DWORD)InterlockedCompareExchange(&g_wanPubIpNet, 0, 0);
                    WORD  oldPt = (WORD)InterlockedCompareExchange(&g_wanPubPortHost, 0, 0);
                    g_stunPortCF = pH;
                    InterlockedExchange(&g_wanPubIpNet, (LONG)ipN);
                    InterlockedExchange(&g_wanPubPortHost, (LONG)pH);
                    if (g_stunPortG) InterlockedExchange(&g_wanNatType, (g_stunPortG == g_stunPortCF) ? 1 : 2);
                    if (oldIp != ipN || oldPt != pH) {
                        IN_ADDR a; a.s_addr = ipN;
                        char ipS[16]; fmt_ip(a, ipS);
                        logf("WAN STUN(CF) pub=%s:%u nat=%ld (B2c-142)", ipS, (unsigned)pH, (long)g_wanNatType);
                        InterlockedExchange(&g_wanNeedPublish, 1);
                    }
                } else if (xlp_stun_parse_resp(buf, r, g_stunTxG, &ipN, &pH)) {
                    g_stunPortG = pH;
                    if (g_stunPortCF) InterlockedExchange(&g_wanNatType, (g_stunPortG == g_stunPortCF) ? 1 : 2);
                    if (!InterlockedCompareExchange(&g_wanPubIpNet, 0, 0)) {
                        InterlockedExchange(&g_wanPubIpNet, (LONG)ipN);
                        InterlockedExchange(&g_wanPubPortHost, (LONG)pH);
                        InterlockedExchange(&g_wanNeedPublish, 1);
                    }
                }
                continue;
            }
            if (r < (int)sizeof(XwmxHdr)) continue;
            const XwmxHdr *h = (const XwmxHdr *)buf;
            if (h->ver != 1) continue;
            if (memcmp(h->magic, "XWPN", 4) == 0 && r == (int)sizeof(XwmxHdr)) {
                if (xlp_pkt_mac8(buf, 12) != h->mac8) continue;
                IN_ADDR virt = {0}; int pIdx = -1;
                xlp_peer_on_wan_punch((ULONGLONG)h->senderTag, from, h->flags == 1, &virt, &pIdx);
                if (h->flags == 0) wan_send_punch(from, 1);
                continue;
            }
            if (memcmp(h->magic, "XWMX", 4) == 0) {
                int payLen = r - (int)sizeof(XwmxHdr);
                BYTE macBuf[12 + XLP_WAN_RX_MAXLEN];
                memcpy(macBuf, buf, 12);
                if (payLen > 0) memcpy(macBuf + 12, buf + sizeof(XwmxHdr), payLen);
                if (xlp_pkt_mac8(macBuf, 12 + (size_t)payLen) != h->mac8) continue;
                IN_ADDR virt = {0}; int pIdx = -1;
                xlp_peer_on_wan_punch((ULONGLONG)h->senderTag, from, true, &virt, &pIdx);
                if (pIdx < 0) continue;
                const BYTE *pay = buf + sizeof(XwmxHdr);
                if (h->dstChan == XLP_CHAN_BONFIRE) {
                    wan_bf_push(virt, pay, payLen);
                } else if (h->dstChan == XLP_CHAN_VOICE || h->dstChan == XLP_CHAN_AVATAR) {
                    voice_on_raw_packet(pay, payLen, virt);
                } else {
                    wan_sockq_push_by_port(h->dstChan, virt, h->srcChan, pay, payLen);
                }
            }
        }
    }
    logf("WAN UDP mux exiting (B2c-142)");
    return 0;
}

// Parse base URL (e.g. "https://ntfy.sh") into host, port, useHttps
static bool xlp_parse_signal_url(const char *url, WCHAR hostOut[128], WORD *portOut, bool *httpsOut) {
    *httpsOut = true;
    *portOut = 443;
    const char *p = url;
    if (_strnicmp(p, "https://", 8) == 0) { p += 8; *httpsOut = true; *portOut = 443; }
    else if (_strnicmp(p, "http://", 7) == 0) { p += 7; *httpsOut = false; *portOut = 80; }
    char h[128]; size_t i = 0;
    while (*p && *p != '/' && *p != ':' && i + 1 < sizeof(h)) h[i++] = *p++;
    h[i] = 0;
    if (*p == ':') { p++; int pr = atoi(p); if (pr > 0 && pr <= 65535) *portOut = (WORD)pr; }
    if (!h[0]) return false;
    MultiByteToWideChar(CP_UTF8, 0, h, -1, hostOut, 128);
    return true;
}

static bool xlp_ntfy_publish_beacon(HINTERNET hConn, bool useHttps, DWORD seq, IN_ADDR lanIp, WORD lanPort) {
    DWORD pubIp = (DWORD)InterlockedCompareExchange(&g_wanPubIpNet, 0, 0);
    WORD  pubPt = (WORD)InterlockedCompareExchange(&g_wanPubPortHost, 0, 0);
    if (!pubIp || !pubPt || !g_roomCryptoReady) return false;

    WanBeaconPlain b;
    memset(&b, 0, sizeof(b));
    b.ver = 1;
    b.natType = (BYTE)InterlockedCompareExchange(&g_wanNatType, 0, 0);
    b.wanLocalPort = g_wanLocalPort;
    b.nodeId = g_myNodeId;
    b.xuid = g_myXuid;
    b.pubIp = pubIp;
    b.pubPort = pubPt;
    b.lanPort = lanPort;
    b.lanIp = lanIp.s_addr;
    // Current Unix UTC timestamp
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    ULONGLONG t = ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    b.tsUtc = (DWORD)((t - 116444736000000000ULL) / 10000000ULL);
    b.seq = seq;
    strncpy(b.name, g_myName, 15);

    BYTE wire[12 + sizeof(WanBeaconPlain) + 16];
    if (!xlp_gcm_encrypt((const BYTE *)&b, sizeof(b), wire, wire + 12, wire + 12 + sizeof(b))) return false;
    char body[256];
    int bodyLen = xlp_b64url_encode(wire, sizeof(wire), body, sizeof(body));
    if (bodyLen <= 0) return false;

    WCHAR pathW[128];
    _snwprintf_s(pathW, 128, _TRUNCATE, L"/%S", g_roomTopic);
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"POST", pathW, NULL, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, useHttps ? WINHTTP_FLAG_SECURE : 0);
    if (!hReq) return false;
    BOOL ok = WinHttpSendRequest(hReq, L"Content-Type: text/plain\r\n", (DWORD)-1L, body, (DWORD)bodyLen, (DWORD)bodyLen, 0);
    if (ok) ok = WinHttpReceiveResponse(hReq, NULL);
    DWORD status = 0, stSz = sizeof(status);
    if (ok) WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &stSz, WINHTTP_NO_HEADER_INDEX);
    WinHttpCloseHandle(hReq);
    logf("WAN signal publish seq=%lu status=%lu ok=%d (B2c-142)", (unsigned long)seq, (unsigned long)status, (int)ok);
    return ok && status >= 200 && status < 300;
}

static void xlp_handle_signal_line(const char *line) {
    // Minimal JSON extraction for ntfy NDJSON: find "event":"message" and "message":"<b64>"
    if (!strstr(line, "\"event\":\"message\"")) return;
    const char *mp = strstr(line, "\"message\":\"");
    if (!mp) return;
    mp += 11;
    const char *end = strchr(mp, '"');
    if (!end || end <= mp || (end - mp) > 256) return;
    BYTE raw[12 + sizeof(WanBeaconPlain) + 16];
    int rlen = xlp_b64url_decode(mp, (int)(end - mp), raw, sizeof(raw));
    if (rlen != (int)sizeof(raw)) return;
    WanBeaconPlain b;
    if (!xlp_gcm_decrypt(raw, raw + 12, sizeof(WanBeaconPlain), raw + 12 + sizeof(WanBeaconPlain), (BYTE *)&b)) return;
    if (b.ver != 1 || b.nodeId == 0 || b.nodeId == g_myNodeId) return;
    // Freshness is enforced by ntfy.sh server-side ?since=5m and authenticity by AES-256-GCM AEAD (immune to PC clock skew)
    b.name[15] = 0;
    xlp_sanitize_name(b.name, 15);
    xlp_peer_on_wan_beacon(b);
}

// B2c-144: Dedicated non-blocking publisher thread so replies never stall behind NDJSON GET stream reads
static DWORD WINAPI xlp_wan_pub_thread(LPVOID) {
    WCHAR hostW[128]; WORD port = 443; bool useHttps = true;
    if (!xlp_parse_signal_url(g_signalUrl, hostW, &port, &useHttps)) return 0;
    HINTERNET hSess = WinHttpOpen(L"DarkSoulsCoop/144-pub", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) { logf("WAN pub WinHttpOpen failed err=%lu (B2c-144)", GetLastError()); return 0; }
    WinHttpSetTimeouts(hSess, 5000, 5000, 5000, 5000);
    HINTERNET hConn = WinHttpConnect(hSess, hostW, port, 0);
    if (!hConn) { WinHttpCloseHandle(hSess); return 0; }

    extern IN_ADDR xlp_get_local_lan_ip();
    extern WORD xlp_get_listen_port();
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&g_wanStop, 0, 0); i++) {
        if (InterlockedCompareExchange(&g_wanPubIpNet, 0, 0)) break;
        Sleep(100);
    }

    DWORD seq = 0;
    DWORD lastPub = 0;
    while (!InterlockedCompareExchange(&g_wanStop, 0, 0)) {
        DWORD now = GetTickCount();
        bool havePub = (InterlockedCompareExchange(&g_wanPubIpNet, 0, 0) != 0);
        bool wantNow = (InterlockedCompareExchange(&g_wanNeedPublish, 0, 0) != 0);
        bool dueInit = (lastPub == 0 && havePub);
        bool dueReply = (wantNow && havePub && (lastPub == 0 || (now - lastPub) >= 4000u));
        bool dueHeartbeat = (lastPub != 0 && havePub && (now - lastPub) >= 90000u);
        if (dueInit || dueReply || dueHeartbeat) {
            InterlockedExchange(&g_wanNeedPublish, 0);
            xlp_ntfy_publish_beacon(hConn, useHttps, ++seq, xlp_get_local_lan_ip(), xlp_get_listen_port());
            lastPub = GetTickCount();
        }
        Sleep(200);
    }
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    logf("WAN pub thread exiting (B2c-144)");
    return 0;
}

static DWORD WINAPI xlp_wan_signal_thread(LPVOID) {
    WCHAR hostW[128]; WORD port = 443; bool useHttps = true;
    if (!xlp_parse_signal_url(g_signalUrl, hostW, &port, &useHttps)) return 0;
    HINTERNET hSess = WinHttpOpen(L"DarkSoulsCoop/144", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) { logf("WAN WinHttpOpen failed err=%lu (B2c-144)", GetLastError()); return 0; }
    WinHttpSetTimeouts(hSess, 5000, 5000, 8000, 65000);
    HINTERNET hConn = WinHttpConnect(hSess, hostW, port, 0);
    if (!hConn) { WinHttpCloseHandle(hSess); return 0; }

    WCHAR streamPath[160];
    _snwprintf_s(streamPath, 160, _TRUNCATE, L"/%S/json?since=5m", g_roomTopic);
    while (!InterlockedCompareExchange(&g_wanStop, 0, 0)) {
        HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", streamPath, NULL, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES, useHttps ? WINHTTP_FLAG_SECURE : 0);
        if (!hReq) { Sleep(5000); continue; }
        if (WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(hReq, NULL)) {
            char lineBuf[2048];
            int lineLen = 0;
            while (!InterlockedCompareExchange(&g_wanStop, 0, 0)) {
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(hReq, &avail)) break;
                if (avail == 0) { Sleep(100); continue; }
                char chunk[1024];
                DWORD toRead = (avail < sizeof(chunk)) ? avail : (DWORD)sizeof(chunk);
                DWORD readBytes = 0;
                if (!WinHttpReadData(hReq, chunk, toRead, &readBytes) || readBytes == 0) break;
                for (DWORD i = 0; i < readBytes; i++) {
                    char c = chunk[i];
                    if (c == '\n') {
                        lineBuf[lineLen] = 0;
                        if (lineLen > 0) xlp_handle_signal_line(lineBuf);
                        lineLen = 0;
                    } else if (c != '\r' && lineLen + 1 < (int)sizeof(lineBuf)) {
                        lineBuf[lineLen++] = c;
                    }
                }
            }
        }
        WinHttpCloseHandle(hReq);
        if (!InterlockedCompareExchange(&g_wanStop, 0, 0)) Sleep(3000);
    }
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    logf("WAN signal thread exiting (B2c-142)");
    return 0;
}

static void xlp_wan_start() {
    if (!g_wanEnabled || !g_roomCryptoReady || g_wanThread) return;
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return;
    disable_udp_connreset(s);
    int bsz = 262144;
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&bsz, sizeof(bsz));
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&bsz, sizeof(bsz));
    u_long nb = 1; ioctlsocket(s, FIONBIO, &nb);
    sockaddr_in sin; memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = INADDR_ANY;
    sin.sin_port = 0;
    if (bind(s, (const sockaddr *)&sin, sizeof(sin)) != 0) { closesocket(s); return; }
    int slen = sizeof(sin);
    if (getsockname(s, (sockaddr *)&sin, &slen) == 0) g_wanLocalPort = ntohs(sin.sin_port);
    g_wanSock = s;
    InterlockedExchange(&g_wanStop, 0);
    g_wanThread = CreateThread(NULL, 0, xlp_wan_udp_thread, NULL, 0, NULL);
    g_wanSigThread = CreateThread(NULL, 0, xlp_wan_signal_thread, NULL, 0, NULL);
    g_wanPubThread = CreateThread(NULL, 0, xlp_wan_pub_thread, NULL, 0, NULL);
}

static void xlp_wan_stop(bool wait) {
    InterlockedExchange(&g_wanStop, 1);
    if (wait) {
        if (g_wanThread) { WaitForSingleObject(g_wanThread, 400); CloseHandle(g_wanThread); g_wanThread = NULL; }
        if (g_wanSigThread) { WaitForSingleObject(g_wanSigThread, 400); CloseHandle(g_wanSigThread); g_wanSigThread = NULL; }
        if (g_wanPubThread) { WaitForSingleObject(g_wanPubThread, 400); CloseHandle(g_wanPubThread); g_wanPubThread = NULL; }
        if (g_wanSock != INVALID_SOCKET) { closesocket(g_wanSock); g_wanSock = INVALID_SOCKET; }
    }
}
