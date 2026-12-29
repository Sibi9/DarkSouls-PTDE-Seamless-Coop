// xlivelite: minimal GFWL xlive.dll replacement for private 2-player
// Dark Souls PTDE sessions (direct peer connection, no servers).
//
// DATA.exe imports 91 xlive functions by ordinal. Session/search/QoS/
// addressing are implemented for real (self-consistent two-peer model:
// fixed session nonce + kid from xlivelite.ini, SearchEx fabricates the
// configured peer, XnAddr carries plain IP+port); sockets pass through
// to Winsock; identity/profile mirror the offline XLiveLess semantics
// (positional xlive.ini, two-phase profile reads, identity ProtectData)
// so existing saves keep working. Everything else is a safe stub.
// Exports are by ordinal via xlive.def (generated from the verified
// signatures table). Config: xlivelite.ini beside this DLL:
//   [Peer] PeerIP=127.0.0.1 ListenIP=0.0.0.0 ListenPort=3074
//          PeerXUID=0x1122334400000001 SessionNonce=0x1122334455667788
// Struct layouts from xlivedefs.h (adapted from Microsoft GFWL SDK
// definitions, as in the public-domain XLiveLess headers).

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <d3d9.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <objidl.h>
#include <gdiplus.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <intrin.h>

// Struct layouts below match the GFWL SDK definitions used by the game
// (sizes verified against the reference header and game disassembly).
typedef ULONGLONG XUID;
typedef XUID *PXUID;
typedef struct {
    IN_ADDR ina;
    IN_ADDR inaOnline;
    WORD wPortOnline;
    BYTE abEnet[6];
    BYTE abOnline[20];
} XNADDR;
typedef struct { BYTE ab[8]; } XNKID;
typedef struct { BYTE ab[16]; } XNKEY;
typedef struct _XOVERLAPPED {
    ULONG_PTR InternalLow;
    ULONG_PTR InternalHigh;
    ULONG_PTR InternalContext;
    HANDLE hEvent;
    void *pCompletionRoutine;
    DWORD_PTR dwCompletionContext;
    DWORD dwExtendedError;
} XOVERLAPPED, *PXOVERLAPPED;
typedef enum {
    eXUserSigninState_NotSignedIn = 0,
    eXUserSigninState_SignedInLocally = 1,
    eXUserSigninState_SignedInToLive = 2
} XUSER_SIGNIN_STATE;
#define XUSER_INFO_FLAG_LIVE_ENABLED 0x00000001
typedef struct _XUSER_SIGNIN_INFO {
    XUID xuid;
    DWORD dwInfoFlags;
    XUSER_SIGNIN_STATE UserSigninState;
    DWORD dwGuestNumber;
    DWORD dwSponsorUserIndex;
    CHAR szUserName[16];
} XUSER_SIGNIN_INFO, *PXUSER_SIGNIN_INFO;
typedef enum {
    XSOURCE_NO_VALUE = 0,
    XSOURCE_DEFAULT = 1,
    XSOURCE_TITLE = 2,
    XSOURCE_PERMISSION_DENIED = 3
} XUSER_PROFILE_SOURCE;
typedef struct {
    BYTE type;
    BYTE _pad[7];
    union {
        LONG nData;
        LONGLONG i64Data;
        double dblData;
        struct { DWORD cbData; LPWSTR pwszData; } string;
        float fData;
        struct { DWORD cbData; LPBYTE pbData; } binary;
        FILETIME ftData;
    };
} XUSER_DATA, *PXUSER_DATA;
typedef struct _XUSER_PROFILE_SETTING {
    XUSER_PROFILE_SOURCE source;
    union { DWORD dwUserIndex; XUID xuid; } user;
    DWORD dwSettingId;
    XUSER_DATA data;
} XUSER_PROFILE_SETTING, *PXUSER_PROFILE_SETTING;
typedef struct _XUSER_READ_PROFILE_SETTING_RESULT {
    DWORD dwSettingsLen;
    XUSER_PROFILE_SETTING *pSettings;
} XUSER_READ_PROFILE_SETTING_RESULT, *PXUSER_READ_PROFILE_SETTING_RESULT;
typedef struct {
    XNKID sessionID;
    XNADDR hostAddress;
    XNKEY keyExchangeKey;
} XSESSION_INFO, *PXSESSION_INFO;
typedef struct { DWORD dwPropertyId; XUSER_DATA value; } XUSER_PROPERTY, *PXUSER_PROPERTY;
typedef struct { DWORD dwContextId; DWORD dwValue; } XUSER_CONTEXT, *PXUSER_CONTEXT;
typedef struct _XSESSION_SEARCHRESULT {
    XSESSION_INFO info;
    DWORD dwOpenPublicSlots;
    DWORD dwOpenPrivateSlots;
    DWORD dwFilledPublicSlots;
    DWORD dwFilledPrivateSlots;
    DWORD cProperties;
    DWORD cContexts;
    PXUSER_PROPERTY pProperties;
    PXUSER_CONTEXT pContexts;
} XSESSION_SEARCHRESULT, *PXSESSION_SEARCHRESULT;
typedef struct {
    BYTE bFlags;
    BYTE bReserved;
    WORD cProbesXmit;
    WORD cProbesRecv;
    WORD cbData;
    BYTE *pbData;
    WORD wRttMinInMsecs;
    WORD wRttMedInMsecs;
    DWORD dwUpBitsPerSec;
    DWORD dwDnBitsPerSec;
} XNQOSINFO;
typedef struct {
    UINT cxnqos;
    UINT cxnqosPending;
    XNQOSINFO axnqosinfo[1];
} XNQOS;
typedef struct {
    DWORD dwId;
    LPWSTR pwszLabel;
    LPWSTR pwszDescription;
    LPWSTR pwszUnachieved;
    DWORD dwImageId;
    DWORD dwCred;
    FILETIME ftAchieved;
    DWORD dwFlags;
} XACHIEVEMENT_DETAILS;
typedef struct _XUSER_ACHIEVEMENT {
    DWORD dwUserIndex;
    DWORD dwAchievementId;
} XUSER_ACHIEVEMENT, *PXUSER_ACHIEVEMENT;
typedef struct _MESSAGEBOX_RESULT {
    union { DWORD dwButtonPressed; WORD rgwPasscode[4]; };
} MESSAGEBOX_RESULT, *PMESSAGEBOX_RESULT;
typedef struct {
    DWORD dwBytesTotal;
    XUID xuidOwner;
    FILETIME ftCreated;
} XSTORAGE_DOWNLOAD_TO_MEMORY_RESULTS;
typedef DWORD XSTORAGE_FACILITY;

static HMODULE g_hDll = NULL;
static volatile LONG g_initState = 0;  // B2c-139: 0=uninit, 1=initing, 2=ready
static char g_myName[16] = "Player1";
static ULONGLONG g_myXuid = 0x1122334400000001ULL;
static int g_online = 1;
static bool g_diagHooks = false;   // B2c-132: [Debug] DiagHooks=0 (OFF by default; keeps 24 essential hooks only)
static bool g_verboseLog = false;  // B2c-132: [Debug] VerboseLog=0 (OFF by default; lean logs)
static bool g_coopAutoSummon       = true;  // B2c-135: [Coop] AutoSummon=1
static bool g_coopHideGlow         = true;  // B2c-135: [Coop] HidePhantomGlow=1
static bool g_coopNoMpFogWalls     = true;  // B2c-135: [Coop] NoMpFogWalls=1
static bool g_coopNoAreaKick       = true;  // B2c-135: [Coop] NoAreaLeaveKick=1
static bool g_coopEstus            = true;  // B2c-135: [Coop] SeamlessEstus=1
static bool g_coopPhantomSound     = true;  // B2c-138: [Coop] RestorePhantomSound=1
static bool g_coopBonfire          = true;  // B2c-138: [Coop] CoopBonfire=1
static bool g_coopBonfireSync      = true;  // B2c-138: [Coop] BonfireSyncBoth=1
static bool g_coopStarterSoapstone = true;  // B2c-139: [Coop] StarterSoapstone=1
static bool g_coopAsylum           = true;  // B2c-139: [Coop] AsylumCoop=1
static bool g_coopAllowHollow      = true;  // B2c-139: [Coop] AllowHollowSummon=1
static bool g_coopNoBossKick       = true;  // B2c-141: [Coop] NoBossClearKick=1
static bool g_coopFourPlayer       = true;  // B2c-142: [Coop] FourPlayerCoop=1 (1 Host + up to 3 White Phantoms = 4)

static const int MAX_PEERS = 3;
enum PeerRoute { ROUTE_NONE = 0, ROUTE_LAN = 1, ROUTE_WAN = 2 };

// B2c-139/142: zero-config auto-identity / auto-port / XLAN+WAN discovery state
static bool g_nameAuto       = true;
static bool g_xuidAuto       = true;
static bool g_autoDiscover   = true;
static bool g_peerIpAuto     = true;
static bool g_listenPortAuto = true;
static bool g_peerPortAuto   = true;
static bool g_peerXuidAuto   = true;
static bool g_peerNameAuto   = true;
static WORD g_discoverPort   = 3099;
static HANDLE g_slotMutex    = NULL;
static int g_portSlot        = 0;  // 0..3 -> 3074..3077

static CRITICAL_SECTION g_peerCS;
static volatile LONG g_peerCSInit     = 0;
static volatile LONG g_peerPortAtomic = 3074;  // legacy fallback read

struct PeerSlot {
    bool        active;
    PeerRoute   route;
    IN_ADDR     ip;              // real wire IP (127.0.0.1 for same-PC, LAN IP for remote PC)
    IN_ADDR     virtualIna;      // unique IN_ADDR shown to DS1
    WORD        port;            // peer's 10011 listenPort (3074..3077)
    WORD        discPort;        // peer's XLAN UDP port (3099..3096)
    sockaddr_in wanAddr;         // direct WAN UDP address (for ROUTE_WAN)
    IN_ADDR     wanLanIp;        // peer's reported LAN IP (for hairpin punch)
    WORD        wanLocalPort;    // peer's g_wanSock local port
    bool        wanPunched;
    DWORD       wanLastPunchTick;
    ULONGLONG   xuid;
    ULONGLONG   nodeId;
    char        name[16];        // sanitized [A-Za-z0-9_-]
    DWORD       lastSeenTick;
    DWORD       lastLanTick;
    LONG        gen;
};

struct PeerTableSnapshot {
    IN_ADDR   localLanIp;
    ULONGLONG nonce;
    XNKEY     key;
    int       activeCount;
    PeerSlot  peers[MAX_PEERS];
};

// Protected by g_peerCS (strictly a leaf lock: POD copies only, never call logf/Winsock/game code inside):
static IN_ADDR g_localLanIp = {0};
static IN_ADDR g_peerIp = {0};
static IN_ADDR g_listenIp = {0};
static WORD g_listenPort = 3074;
static WORD g_peerPort = 3074;
static ULONGLONG g_peerXuid = 0x1122334400000002ULL;
static char g_peerNameA[16] = "";
static ULONGLONG g_nonce = 0x1122334455667788ULL;
static XNKEY g_key;
static bool g_peerDiscovered = false;
static LONG g_peerGen = 0;
static ULONGLONG g_peerNodeId = 0;
static WORD g_peerDiscPort = 3099;
static DWORD g_peerLastSeenTick = 0;
static PeerSlot g_peers[MAX_PEERS];

static HANDLE g_discThread = NULL;
static volatile LONG g_discStop = 0;

struct PeerSnapshot {
    IN_ADDR   peerIp;
    IN_ADDR   localLanIp;
    WORD      peerPort;
    ULONGLONG peerXuid;
    ULONGLONG nonce;
    XNKEY     key;
    char      peerName[16];
    bool      discovered;
    LONG      gen;
    ULONGLONG peerNodeId;
};

static void peer_cs_ensure() {
    if (g_peerCSInit != 2) {
        if (InterlockedCompareExchange(&g_peerCSInit, 1, 0) == 0) {
            InitializeCriticalSection(&g_peerCS);
            InterlockedExchange(&g_peerCSInit, 2);
        } else {
            while (g_peerCSInit != 2) Sleep(0);
        }
    }
}

static void peer_get_table_snapshot(PeerTableSnapshot *out) {
    peer_cs_ensure();
    EnterCriticalSection(&g_peerCS);
    out->localLanIp = g_localLanIp;
    out->nonce = g_nonce;
    out->key = g_key;
    out->activeCount = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        out->peers[i] = g_peers[i];
        out->peers[i].name[15] = 0;
        if (g_peers[i].active) out->activeCount++;
    }
    LeaveCriticalSection(&g_peerCS);
}

static void peer_get_snapshot(PeerSnapshot *out) {
    peer_cs_ensure();
    EnterCriticalSection(&g_peerCS);
    out->peerIp      = g_peerIp;
    out->localLanIp  = g_localLanIp;
    out->peerPort    = g_peerPort;
    out->peerXuid    = g_peerXuid;
    out->nonce       = g_nonce;
    out->key         = g_key;
    memcpy(out->peerName, g_peerNameA, 16);
    out->peerName[15] = 0;
    out->discovered  = g_peerDiscovered;
    out->gen         = g_peerGen;
    out->peerNodeId  = g_peerNodeId;
    LeaveCriticalSection(&g_peerCS);
}

static void fmt_ip(IN_ADDR a, char out[16]) {
    _snprintf_s(out, 16, _TRUNCATE, "%u.%u.%u.%u",
                (unsigned)a.S_un.S_un_b.s_b1, (unsigned)a.S_un.S_un_b.s_b2,
                (unsigned)a.S_un.S_un_b.s_b3, (unsigned)a.S_un.S_un_b.s_b4);
}

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
static void disable_udp_connreset(SOCKET s) {
    BOOL bNew = FALSE;
    DWORD br = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &bNew, sizeof(bNew), NULL, 0, &br, NULL, NULL);
}

static bool g_sessionCreated = false;
static bool g_sessionStarted = false;
static volatile LONG g_joinedRemoteCount = 0;
static void *g_sessionObj = NULL;
static unsigned long g_sendCount = 0;
static unsigned long g_recvCount = 0;

static void dll_dir(char *out, size_t cap) {
    GetModuleFileNameA(g_hDll, out, (DWORD)cap);
    char *s = strrchr(out, '\\');
    if (s) s[1] = 0;
    else out[0] = 0;
}

static void logf(const char *fmt, ...);
#include "xlive_peers.h"
#include "xlive_voice_hud.h"

// Bridge functions required by xlive_peers.h & xlive_voice_hud.h
IN_ADDR xlp_get_local_lan_ip() {
    PeerSnapshot s; peer_get_snapshot(&s);
    return s.localLanIp;
}
WORD xlp_get_listen_port() { return g_listenPort; }

static IN_ADDR xlp_make_virt_wan_ip(int slotIdx) {
    IN_ADDR a; a.s_addr = htonl(0x0AFA0001u + (DWORD)(slotIdx & 0xFF)); // 10.250.0.1..3
    return a;
}
static IN_ADDR xlp_make_virt_loopback_ip(int peerPort) {
    IN_ADDR a; a.s_addr = htonl(0x7F000001u + (DWORD)xlp_slot_from_port((WORD)peerPort)); // 127.0.0.1..4
    return a;
}

static void xlp_sync_primary_peer_locked() {
    // Keep legacy scalar mirrors synced with first active peer for minimal churn
    for (int i = 0; i < MAX_PEERS; i++) {
        if (g_peers[i].active) {
            g_peerIp = (g_peers[i].route == ROUTE_WAN) ? g_peers[i].virtualIna : g_peers[i].ip;
            g_peerPort = g_peers[i].port;
            g_peerXuid = g_peers[i].xuid;
            memcpy(g_peerNameA, g_peers[i].name, 16);
            g_peerNameA[15] = 0;
            g_peerNodeId = g_peers[i].nodeId;
            g_peerDiscovered = true;
            g_peerLastSeenTick = g_peers[i].lastSeenTick;
            InterlockedExchange(&g_peerPortAtomic, (LONG)g_peerPort);
            return;
        }
    }
}

static bool xlp_peer_find_by_node_or_addr(ULONGLONG nodeId, const sockaddr_in &from, int *outIdx, IN_ADDR *outVirt) {
    peer_cs_ensure();
    bool ok = false;
    EnterCriticalSection(&g_peerCS);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!g_peers[i].active) continue;
        if ((nodeId && g_peers[i].nodeId == nodeId) ||
            (from.sin_addr.s_addr && g_peers[i].wanAddr.sin_addr.s_addr == from.sin_addr.s_addr &&
             g_peers[i].wanAddr.sin_port == from.sin_port)) {
            if (outIdx) *outIdx = i;
            if (outVirt) *outVirt = g_peers[i].virtualIna;
            ok = true;
            break;
        }
    }
    LeaveCriticalSection(&g_peerCS);
    return ok;
}

static void xlp_peer_on_wan_beacon(const WanBeaconPlain &b) {
    peer_cs_ensure();
    DWORD now = GetTickCount();
    int slot = -1;
    bool needReplyPub = false;
    EnterCriticalSection(&g_peerCS);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (g_peers[i].active && (g_peers[i].nodeId == b.nodeId || (b.xuid != 0 && g_peers[i].xuid == b.xuid))) { slot = i; break; }
    }
    if (slot < 0) {
        for (int i = 0; i < MAX_PEERS; i++) {
            if (!g_peers[i].active) { slot = i; break; }
        }
    }
    if (slot < 0) {
        DWORD oldest = 0;
        for (int i = 0; i < MAX_PEERS; i++) {
            DWORD age = now - g_peers[i].lastSeenTick;
            if (age > 15000u && age > oldest) { oldest = age; slot = i; }
        }
    }
    if (slot >= 0) {
        PeerSlot &p = g_peers[slot];
        bool lanFresh = (p.active && p.route == ROUTE_LAN && p.lastLanTick != 0 && (now - p.lastLanTick) <= 8000u);
        bool epChanged = !p.active || p.nodeId != b.nodeId || p.wanAddr.sin_addr.s_addr != b.pubIp || ntohs(p.wanAddr.sin_port) != b.pubPort;
        p.active = true;
        p.nodeId = b.nodeId;
        p.xuid = (b.xuid && b.xuid != g_myXuid) ? b.xuid : (g_myXuid ^ (0xA5A5A5ULL + (ULONGLONG)slot));
        if (b.name[0] && strcmp(b.name, g_myName) != 0) {
            strncpy(p.name, b.name, 15); p.name[15] = 0;
        } else {
            _snprintf_s(p.name, 16, _TRUNCATE, "Player%d", slot + 2);
        }
        p.port = (b.lanPort >= 1024 && b.lanPort <= 65500) ? b.lanPort : 3074;
        p.wanAddr.sin_family = AF_INET;
        p.wanAddr.sin_addr.s_addr = b.pubIp;
        p.wanAddr.sin_port = htons(b.pubPort);
        p.wanLanIp.s_addr = b.lanIp;
        p.wanLocalPort = b.wanLocalPort;
        p.lastSeenTick = now;
        if (!lanFresh) {
            bool routeChanged = (p.route != ROUTE_WAN);
            p.route = ROUTE_WAN;
            p.virtualIna = xlp_make_virt_wan_ip(slot);
            p.ip = p.virtualIna;
            if (epChanged || routeChanged) {
                p.wanPunched = false;
                p.wanLastPunchTick = 0;
                p.gen = ++g_peerGen;
                needReplyPub = true;
            }
        } else if (epChanged) {
            needReplyPub = true;
        }
        xlp_sync_primary_peer_locked();
    }
    LeaveCriticalSection(&g_peerCS);
    if (slot >= 0 && needReplyPub) {
        IN_ADDR pa; pa.s_addr = b.pubIp; char ipS[16]; fmt_ip(pa, ipS);
        logf("WAN beacon peer[%d] pub=%s:%u name=%s xuid=%llX (B2c-144)", slot, ipS, (unsigned)b.pubPort, b.name, b.xuid);
        InterlockedExchange(&g_wanNeedPublish, 1);
    }
}

static void xlp_peer_on_wan_punch(ULONGLONG senderTagMatch, const sockaddr_in &from, bool isAck, IN_ADDR *outVirt, int *outIdx) {
    (void)isAck;
    peer_cs_ensure();
    bool newlyPunched = false;
    int idx = -1;
    IN_ADDR virt = {0};
    DWORD now = GetTickCount();
    EnterCriticalSection(&g_peerCS);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!g_peers[i].active) continue;
        bool tagMatch = ((WORD)(g_peers[i].nodeId & 0xFFFFu) == (WORD)senderTagMatch);
        bool addrMatch = (g_peers[i].wanAddr.sin_addr.s_addr != 0 &&
                          g_peers[i].wanAddr.sin_addr.s_addr == from.sin_addr.s_addr &&
                          g_peers[i].wanAddr.sin_port == from.sin_port);
        if (tagMatch || addrMatch) {
            idx = i;
            bool lanFresh = (g_peers[i].route == ROUTE_LAN && g_peers[i].lastLanTick != 0 && (now - g_peers[i].lastLanTick) <= 8000u);
            g_peers[i].wanAddr = from;
            g_peers[i].lastSeenTick = now;
            if (!g_peers[i].wanPunched) {
                g_peers[i].wanPunched = true;
                newlyPunched = true;
            }
            if (!lanFresh && (newlyPunched || g_peers[i].route != ROUTE_WAN)) {
                g_peers[i].route = ROUTE_WAN;
                g_peers[i].virtualIna = xlp_make_virt_wan_ip(i);
                g_peers[i].ip = g_peers[i].virtualIna;
                g_peers[i].gen = ++g_peerGen;
                xlp_sync_primary_peer_locked();
            }
            virt = g_peers[i].virtualIna;
            break;
        }
    }
    LeaveCriticalSection(&g_peerCS);
    if (outVirt) *outVirt = virt;
    if (outIdx) *outIdx = idx;
    if (newlyPunched && idx >= 0) {
        char ipS[16]; fmt_ip(from.sin_addr, ipS);
        logf("WAN P2P hole-punch established! peer[%d]=%s:%u (B2c-144)", idx, ipS, (unsigned)ntohs(from.sin_port));
    }
}

static int xlp_wan_collect_targets(sockaddr_in outAddrs[MAX_PEERS], sockaddr_in outLanAddrs[MAX_PEERS],
                                   bool outPunched[MAX_PEERS], DWORD outLastPunch[MAX_PEERS], int outCountLimit) {
    peer_cs_ensure();
    DWORD now = GetTickCount();
    int n = 0;
    EnterCriticalSection(&g_peerCS);
    for (int i = 0; i < MAX_PEERS && n < outCountLimit; i++) {
        bool lanFresh = (g_peers[i].route == ROUTE_LAN && g_peers[i].lastLanTick != 0 && (now - g_peers[i].lastLanTick) <= 8000u);
        if (g_peers[i].active && !lanFresh && g_peers[i].wanAddr.sin_addr.s_addr != 0) {
            outAddrs[n] = g_peers[i].wanAddr;
            memset(&outLanAddrs[n], 0, sizeof(sockaddr_in));
            if (g_peers[i].wanLanIp.s_addr && g_peers[i].wanLocalPort) {
                outLanAddrs[n].sin_family = AF_INET;
                outLanAddrs[n].sin_addr = g_peers[i].wanLanIp;
                outLanAddrs[n].sin_port = htons(g_peers[i].wanLocalPort);
            }
            outPunched[n] = g_peers[i].wanPunched;
            outLastPunch[n] = g_peers[i].wanLastPunchTick;
            n++;
        }
    }
    LeaveCriticalSection(&g_peerCS);
    return n;
}

static void xlp_wan_mark_punch_sent(int targetOrd, DWORD nowTick) {
    peer_cs_ensure();
    int n = 0;
    EnterCriticalSection(&g_peerCS);
    for (int i = 0; i < MAX_PEERS; i++) {
        bool lanFresh = (g_peers[i].route == ROUTE_LAN && g_peers[i].lastLanTick != 0 && (nowTick - g_peers[i].lastLanTick) <= 8000u);
        if (g_peers[i].active && !lanFresh && g_peers[i].wanAddr.sin_addr.s_addr != 0) {
            if (n == targetOrd) { g_peers[i].wanLastPunchTick = nowTick; break; }
            n++;
        }
    }
    LeaveCriticalSection(&g_peerCS);
}

static void voice_broadcast_packet(const void *buf, int len, WORD wanChan) {
    PeerTableSnapshot snap;
    peer_get_table_snapshot(&snap);
    for (int i = 0; i < MAX_PEERS; i++) {
        const PeerSlot &p = snap.peers[i];
        if (!p.active) continue;
        if (p.route == ROUTE_WAN) {
            wan_send_mux_raw(p.wanAddr, wanChan, wanChan, buf, len);
        } else if (g_voiceSock != INVALID_SOCKET && p.ip.s_addr != 0) {
            sockaddr_in dst; memset(&dst, 0, sizeof(dst));
            dst.sin_family = AF_INET;
            dst.sin_addr = p.ip;
            dst.sin_port = htons(xlp_voice_port(p.port));
            sendto(g_voiceSock, (const char *)buf, len, 0, (const sockaddr *)&dst, sizeof(dst));
        }
    }
}

// logf is called from several game threads; serialise whole-line
// writes so concurrent fopen/vfprintf pairs cannot interleave and
// corrupt lines (observed once in the v1.3 boot log).
static CRITICAL_SECTION g_logLock;
static volatile LONG g_logLockInit = 0;
static void logf(const char *fmt, ...) {
    if (InterlockedCompareExchange(&g_logLockInit, 1, 0) == 0) {
        InitializeCriticalSection(&g_logLock);
    }
    EnterCriticalSection(&g_logLock);
    char path[MAX_PATH];
    dll_dir(path, sizeof(path));
    strcat(path, "xlivelite.log");
    FILE *f = fopen(path, "a");
    if (f) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fprintf(f, "%02d:%02d:%02d.%03d ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
        va_list ap;
        va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fputc('\n', f);
        fclose(f);
    }
    LeaveCriticalSection(&g_logLock);
}

// B2c-17: crash diagnostics. Vectored handler captures the call stack when
// the game CRT aborts (0x40000015, e.g. _purecall -> abort at DATA+0x6F17F0)
// or fast-fails / access-violates inside DATA.exe, then continues search so
// the original crash/dialog still happens. Uses TryEnter so it cannot
// deadlock against a logf already in progress on the crashing thread.
typedef USHORT(WINAPI *pfnCaptureBT)(ULONG, ULONG, PVOID *, BOOLEAN);
static pfnCaptureBT g_captureBT = NULL;
static volatile LONG g_vehCount = 0;
static volatile LONG g_vehAvCount = 0;
static volatile LONG g_vehAnyCount = 0;
static volatile LONG g_vehEhCount = 0;
static void veh_logf(const char *fmt, ...) {
    // B2c-21: raw lock-free append (previous TryEnter version silently dropped
    // crash records when another thread held g_logLock at abort time).
    char path[MAX_PATH];
    dll_dir(path, sizeof(path));
    strcat(path, "xlivelite.log");
    char body[768];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(body, sizeof(body), _TRUNCATE, fmt, ap);
    va_end(ap);
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[1024];
    int tl = _snprintf_s(line, sizeof(line), _TRUNCATE, "%02d:%02d:%02d.%03d ", st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    if (tl < 0) tl = 0;
    int bl = (int)strlen(body);
    if (tl + bl + 2 >= (int)sizeof(line)) bl = (int)sizeof(line) - tl - 2;
    if (bl < 0) bl = 0;
    memcpy(line + tl, body, bl);
    line[tl + bl] = '\n';
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, line, (DWORD)(tl + bl + 1), &wr, NULL);
        CloseHandle(h);
    }
}
static void veh_walk_ebp(const char *tag, DWORD ebp0) {
    DWORD ebp = ebp0;
    for (int i = 0; i < 24; i++) {
        if (!ebp || (ebp & 3)) break;
        DWORD nxt = 0, ret = 0;
        __try {
            nxt = *(DWORD *)(ULONG_PTR)ebp;
            ret = *(DWORD *)(ULONG_PTR)(ebp + 4);
        } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
        veh_logf("VEH-WALK %s [%d] ebp=%08X ret=%08X", tag, i, ebp, ret);
        if (!nxt || nxt <= ebp) break;
        ebp = nxt;
    }
}
static void veh_scan_stack(const char *tag, DWORD esp0) {
    int shown = 0;
    for (DWORD off = 0; off < 0x900 && shown < 40; off += 4) {
        DWORD v = 0;
        __try {
            v = *(DWORD *)(ULONG_PTR)(esp0 + off);
        } __except (EXCEPTION_EXECUTE_HANDLER) { break; }
        if (v >= 0x401000 && v < 0x1100000) {
            veh_logf("VEH-SCAN %s esp+%03X=%08X", tag, off, v);
            shown++;
        }
    }
}
static bool diag_rd32(DWORD ptr, DWORD *out);  // fwd (defined below install_one_hook)
static volatile LONG g_bpActorArmed = 0;  // B2c-44: one-shot int3 at DDA893 (actor ptr in eax)
static DWORD g_bpActorAddr = 0x00DDA893;
static void bp_write_byte(DWORD addr, BYTE b) {
    DWORD oldProt = 0;
    BYTE *p = (BYTE *)(ULONG_PTR)addr;
    if (VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &oldProt)) {
        *p = b;
        DWORD dummy = 0;
        VirtualProtect(p, 1, oldProt, &dummy);
        FlushInstructionCache(GetCurrentProcess(), p, 1);
    }
}
static void arm_actor_bp() {
    BYTE cur = 0;
    __try { cur = *(BYTE *)(ULONG_PTR)g_bpActorAddr; } __except (EXCEPTION_EXECUTE_HANDLER) { cur = 0; }
    if (cur != 0x50) { logf("ACTORBP arm SKIP byte=%02X at %08X", cur, g_bpActorAddr); return; }
    bp_write_byte(g_bpActorAddr, 0xCC);
    InterlockedExchange(&g_bpActorArmed, 1);
    logf("ACTORBP armed at %08X", g_bpActorAddr);
}
static volatile LONG g_sessSentOnce = 0, g_sessAccepted = 0;  // B2c-59
static DWORD g_placerBObj = 0;  // B2c-61: branch-B session obj captured at placer connect; holder+4 gets consumed after enqueue
static DWORD g_sessBpAddr = 0x00732AD2;  // B2c-58: 732A40 epilogue (pop ebp), al=result, [ebp+8]=&connLocal
static volatile LONG g_sessBpArmed = 0;
static SOCKET g_sessSock = INVALID_SOCKET;
static void arm_sessconn_bp() {
    BYTE cur = 0;
    __try { cur = *(BYTE *)(ULONG_PTR)g_sessBpAddr; } __except (EXCEPTION_EXECUTE_HANDLER) { cur = 0; }
    if (cur != 0x5D) { logf("SESSCONN bp arm SKIP byte=%02X at %08X", cur, g_sessBpAddr); return; }
    bp_write_byte(g_sessBpAddr, 0xCC);
    InterlockedExchange(&g_sessBpArmed, 1);
    logf("SESSCONN bp armed at %08X", g_sessBpAddr);
}
static LONG WINAPI abort_veh(EXCEPTION_POINTERS *ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    DWORD a = (DWORD)ep->ExceptionRecord->ExceptionAddress;
    if (code == 0xC0000005) {  // B2c-90: unwind-skip any AV with valid frame return (bad session-tick calls cascade fix->fix)
        CONTEXT *ctx0 = ep->ContextRecord;
        DWORD ret = 0, frameRet = 0;
        __try { ret = *(DWORD *)(ULONG_PTR)ctx0->Esp; } __except (EXCEPTION_EXECUTE_HANDLER) { ret = 0; }
        __try { frameRet = *(DWORD *)(ULONG_PTR)(ctx0->Ebp + 4); } __except (EXCEPTION_EXECUTE_HANDLER) { frameRet = 0; }
        static volatile LONG skiplog2 = 0;
        if (InterlockedIncrement(&skiplog2) <= 30) veh_logf("VEH-CHK target=%08X espRet=%08X frameRet=%08X esp=%08X ebp=%08X tid=%lu", a, ret, frameRet, ctx0->Esp, ctx0->Ebp, GetCurrentThreadId());
        if (frameRet >= 0x400000 && frameRet < 0x1400000 && frameRet != a) {
            static DWORD lastFrameRet = 0;
            static int sameCount = 0;
            if (frameRet == lastFrameRet) sameCount++; else { lastFrameRet = frameRet; sameCount = 0; }
            if (sameCount >= 3) {  // B2c-91: repeated skip at same frame loops forever -> unwind caller frame too
                DWORD callerEbp = 0, frameRet2 = 0;
                __try { callerEbp = *(DWORD *)(ULONG_PTR)ctx0->Ebp; } __except (EXCEPTION_EXECUTE_HANDLER) { callerEbp = 0; }
                if (callerEbp) __try { frameRet2 = *(DWORD *)(ULONG_PTR)(callerEbp + 4); } __except (EXCEPTION_EXECUTE_HANDLER) { frameRet2 = 0; }
                if (frameRet2 >= 0x400000 && frameRet2 < 0x1400000) {
                    if (skiplog2 <= 30) veh_logf("VEH-SKIP2 double-unwind target=%08X frameRet=%08X frameRet2=%08X tid=%lu", a, frameRet, frameRet2, GetCurrentThreadId());
                    sameCount = 0; lastFrameRet = 0;
                    ctx0->Eip = frameRet2;
                    ctx0->Esp = callerEbp + 4;
                    ctx0->Ebp = callerEbp;
                    ctx0->Eax = 0;
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
                sameCount = 0;
            }
            ctx0->Eip = frameRet;
            ctx0->Esp = ctx0->Ebp + 4;
            ctx0->Eax = 0;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    if (code == 0x80000003 && g_sessBpArmed && (a == g_sessBpAddr || a == g_sessBpAddr + 1)) {
        bp_write_byte(g_sessBpAddr, 0x5D);
        CONTEXT *ctx = ep->ContextRecord;
        DWORD ebp = ctx->Ebp;
        DWORD connPtrPtr = 0, conn = 0, mode = 0;
        if (ebp) {
            diag_rd32(ebp + 8, &connPtrPtr);
            if (connPtrPtr) diag_rd32(connPtrPtr, &conn);
            if (conn) diag_rd32(conn + 0x1C, &mode);
        }
        if (conn && (mode == 8 || mode == 9) && (ctx->Eax & 0xFF) == 1 && InterlockedCompareExchange(&g_sessSentOnce, 1, 0) == 0) {  // B2c-59: once per summon
            BYTE wire[4 + 0x3C];
            wire[0] = 'X';
            wire[1] = 3;
            wire[2] = 0x3C;
            wire[3] = 0;
            DWORD okc = 0;
            __try {
                memcpy(wire + 4, (void *)(ULONG_PTR)(conn + 0x68), 0x3C);
                okc = 0;  // B2c-127: synthetic type3 DISABLED (conn+0x68 is not XSESSION_INFO); build only, never sent below
            } __except (EXCEPTION_EXECUTE_HANDLER) { okc = 0; }
            int sent = -1;
            if (okc) {
                __try {
                    if (g_sessSock == INVALID_SOCKET) g_sessSock = socket(AF_INET, SOCK_DGRAM, 0);
                    if (g_sessSock != INVALID_SOCKET) {
                        sockaddr_in dst;
                        memset(&dst, 0, sizeof(dst));
                        dst.sin_family = AF_INET;
                        dst.sin_addr = g_peerIp;
                        dst.sin_port = htons((WORD)(g_peerPort + 2));
                        sent = sendto(g_sessSock, (const char *)wire, (int)sizeof(wire), 0, (sockaddr *)&dst, sizeof(dst));
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) { sent = -1; }
            }
            veh_logf("SESSCONN synthetic type3 SUPPRESSED (B2c-127) conn=%08X mode=%d sent=%d peerPort=%u tid=%lu", conn, (int)mode, sent, (unsigned)g_peerPort, GetCurrentThreadId());
        }
        ctx->Eip = g_sessBpAddr;
        ctx->EFlags |= 0x100;  // single-step over restored pop ebp, then re-arm in the step handler below
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == 0x80000004 && g_sessBpArmed && a == g_sessBpAddr + 1) {  // STATUS_SINGLE_STEP after sessconn bp
        CONTEXT *ctx = ep->ContextRecord;
        ctx->EFlags &= ~0x100u;
        bp_write_byte(g_sessBpAddr, 0xCC);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == 0x80000003 && g_bpActorArmed && (a == g_bpActorAddr || a == g_bpActorAddr + 1)) {
        InterlockedExchange(&g_bpActorArmed, 0);
        bp_write_byte(g_bpActorAddr, 0x50);
        CONTEXT *ctx = ep->ContextRecord;
        DWORD actor = ctx->Eax;
        DWORD holder = ctx->Esi;
        DWORD vt = 0, h18 = 0;
        if (actor) diag_rd32(actor, &vt);
        if (holder) diag_rd32(holder + 0x18, &h18);
        veh_logf("ACTORBP actor=%08X holder=%08X vt=%08X holder18=%08X tid=%lu", actor, holder, vt, h18, GetCurrentThreadId());
        if (actor) {
            for (DWORD off = 0; off < 0x200; off += 0x20) {
                DWORD d[8] = {0, 0, 0, 0, 0, 0, 0, 0};
                for (int k = 0; k < 8; k++) diag_rd32(actor + off + k * 4, &d[k]);
                veh_logf("ACTORBP +%03X %08X %08X %08X %08X %08X %08X %08X %08X", off, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
            }
        }
        ctx->Eip = g_bpActorAddr;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    {
        if (g_verboseLog || code != 0x406D1388) {
            LONG an = InterlockedIncrement(&g_vehAnyCount);
            if (an <= 12) veh_logf("VEH-ANY #%ld code=%08X addr=%08X tid=%lu", (long)an, code, a, GetCurrentThreadId());
        }
    }
    if (code == 0xE06D7363) {
        // B2c-23: C++ EH throw. The CRT unhandled-exception filter aborts on
        // types 0x19930520/21/22/0x01994000 (bad_alloc family) - capture the
        // throw-site stack here (first chance) to find the corruption source.
        LONG hn = InterlockedIncrement(&g_vehEhCount);
        if (hn <= 8) {
            DWORD i0 = 0, i1 = 0, i2 = 0;
            __try {
                if (ep->ExceptionRecord->NumberParameters > 0) i0 = (DWORD)ep->ExceptionRecord->ExceptionInformation[0];
                if (ep->ExceptionRecord->NumberParameters > 1) i1 = (DWORD)ep->ExceptionRecord->ExceptionInformation[1];
                if (ep->ExceptionRecord->NumberParameters > 2) i2 = (DWORD)ep->ExceptionRecord->ExceptionInformation[2];
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
            veh_logf("VEH-EH #%ld addr=%08X tid=%lu info0=%08X info1=%08X info2=%08X", (long)hn, a, GetCurrentThreadId(), i0, i1, i2);
            veh_walk_ebp("EH", ep->ContextRecord->Ebp);
            veh_scan_stack("EH", ep->ContextRecord->Esp);
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (code != 0x40000015 && code != 0xC0000409 && code != 0xC0000005)
        return EXCEPTION_CONTINUE_SEARCH;
    if (code == 0xC0000005 && a < 0x400000)
        return EXCEPTION_CONTINUE_SEARCH;  // B2c-74: heap-addrs (>=0x1400000) also captured now
    LONG n;
    if (code == 0xC0000005) {
        n = InterlockedIncrement(&g_vehAvCount);
        if (n > 50) return EXCEPTION_CONTINUE_SEARCH;  // B2c-67: raised cap (was 2, burned before real crashes)
    } else {
        n = InterlockedIncrement(&g_vehCount);
        if (n > 6) return EXCEPTION_CONTINUE_SEARCH;
    }
    CONTEXT *ctx = ep->ContextRecord;
    veh_logf("VEH #%ld code=%08X addr=%08X eip=%08X esp=%08X ebp=%08X eax=%08X ecx=%08X edx=%08X esi=%08X edi=%08X",
             (long)n, code, a, ctx->Eip, ctx->Esp, ctx->Ebp, ctx->Eax, ctx->Ecx, ctx->Edx, ctx->Esi, ctx->Edi);
    veh_walk_ebp("ABORT", ctx->Ebp);
    veh_scan_stack("ABORT", ctx->Esp);
    veh_logf("VEH end #%ld", (long)n);
    return EXCEPTION_CONTINUE_SEARCH;
}

// Entry tracing for boot-path stubs: logs only the first 5 calls per
// function so a future hang can be located from xlivelite.log without
// flooding it (many of these are polled every frame).
static CRITICAL_SECTION g_traceLock;
static volatile LONG g_traceLockInit = 0;
static char g_traceNames[160][48];
static int g_traceCounts[160];
static int g_traceN = 0;
static void trace_entry(const char *name, int cap = 5) {
    if (InterlockedCompareExchange(&g_traceLockInit, 1, 0) == 0) {
        InitializeCriticalSection(&g_traceLock);
    }
    int count;
    EnterCriticalSection(&g_traceLock);
    int idx = -1;
    for (int i = 0; i < g_traceN; i++) {
        if (strcmp(g_traceNames[i], name) == 0) { idx = i; break; }
    }
    if (idx < 0) {
        if (g_traceN >= 160) { LeaveCriticalSection(&g_traceLock); return; }
        idx = g_traceN++;
        strncpy(g_traceNames[idx], name, sizeof(g_traceNames[idx]) - 1);
        g_traceNames[idx][sizeof(g_traceNames[idx]) - 1] = 0;
        g_traceCounts[idx] = 0;
    }
    count = ++g_traceCounts[idx];
    LeaveCriticalSection(&g_traceLock);
    int effCap = (!g_verboseLog && cap > 3) ? 3 : cap;
    if (count <= effCap) logf("enter %s #%d", name, count);
}

static char *trim_ws(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
    return s;
}

static bool is_auto_val(const char *s) {
    return !s || !s[0] || _stricmp(s, "auto") == 0;
}

static void parse_xlive_ini() {
    g_nameAuto = true;
    g_xuidAuto = true;
    g_online = 1;
    char path[MAX_PATH];
    dll_dir(path, sizeof(path));
    strcat(path, "xlive.ini");
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *p = trim_ws(line);
        if (!p[0] || p[0] == ';' || p[0] == '#' || p[0] == '[') continue;
        char *eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char *key = trim_ws(p);
        char *val = eq + 1;
        for (char *c = val; *c; c++) { if (*c == ';' || *c == '#') { *c = 0; break; } }
        val = trim_ws(val);
        if (_stricmp(key, "UserName") == 0) {
            if (is_auto_val(val)) {
                g_nameAuto = true;
            } else {
                g_nameAuto = false;
                strncpy(g_myName, val, sizeof(g_myName) - 1);
                g_myName[sizeof(g_myName) - 1] = 0;
            }
        } else if (_stricmp(key, "XUID") == 0) {
            if (is_auto_val(val)) {
                g_xuidAuto = true;
            } else {
                ULONGLONG v = strtoull(val, NULL, 0);
                if (v != 0) { g_myXuid = v; g_xuidAuto = false; }
                else g_xuidAuto = true;
            }
        } else if (_stricmp(key, "Online") == 0) {
            if (val[0]) g_online = atoi(val);
        }
    }
    fclose(f);
}

static void parse_lite_ini() {
    char path[MAX_PATH];
    dll_dir(path, sizeof(path));
    strcat(path, "xlivelite.ini");
    char buf[128];

    memset(&g_peerIp, 0, sizeof(g_peerIp));
    memset(&g_listenIp, 0, sizeof(g_listenIp));
    memset(&g_localLanIp, 0, sizeof(g_localLanIp));
    g_peerIpAuto     = true;
    g_autoDiscover   = true;
    g_listenPortAuto = true;
    g_peerPortAuto   = true;
    g_peerXuidAuto   = true;
    g_peerNameAuto   = true;
    g_peerNameA[0]   = 0;

    if (GetPrivateProfileStringA("Peer", "PeerIP", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v) && strcmp(v, "0.0.0.0") != 0) {
            IN_ADDR a;
            a.s_addr = inet_addr(v);
            if (a.s_addr != INADDR_NONE && a.s_addr != 0) {
                g_peerIp = a;
                g_peerIpAuto = false;
            } else {
                logf("WARN: invalid PeerIP='%s' in xlivelite.ini; using auto-discover (B2c-139)", v);
            }
        }
    }

    if (!g_peerIpAuto) {
        g_autoDiscover = false;
    } else {
        if (GetPrivateProfileStringA("Peer", "AutoDiscover", "", buf, sizeof(buf), path)) {
            char *v = trim_ws(buf);
            if (!is_auto_val(v)) g_autoDiscover = (atoi(v) != 0);
            else g_autoDiscover = true;
        } else {
            g_autoDiscover = true;
        }
        if (!g_autoDiscover) {
            g_peerIp.s_addr = inet_addr("127.0.0.1");
        }
    }
    g_peerDiscovered = !g_autoDiscover;
    g_peerGen = g_peerDiscovered ? 1 : 0;

    if (GetPrivateProfileStringA("Peer", "ListenIP", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            IN_ADDR a;
            a.s_addr = inet_addr(v);
            if (a.s_addr != INADDR_NONE) g_listenIp = a;
            else logf("WARN: invalid ListenIP='%s' in xlivelite.ini; binding 0.0.0.0 (B2c-139)", v);
        }
    }

    g_listenPort = 3074;
    if (GetPrivateProfileStringA("Peer", "ListenPort", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            int p = atoi(v);
            if (p > 0 && p <= 65535) {
                g_listenPort = (WORD)p;
                g_listenPortAuto = false;
            }
        }
    }

    g_peerPort = g_listenPort;
    if (GetPrivateProfileStringA("Peer", "PeerPort", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            int p = atoi(v);
            if (p > 0 && p <= 65535) {
                g_peerPort = (WORD)p;
                g_peerPortAuto = false;
            }
        }
    }

    if (GetPrivateProfileStringA("Peer", "PeerXUID", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            ULONGLONG x = strtoull(v, NULL, 0);
            if (x != 0) { g_peerXuid = x; g_peerXuidAuto = false; }
        }
    }

    if (GetPrivateProfileStringA("Peer", "SessionNonce", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            ULONGLONG x = strtoull(v, NULL, 0);
            if (x != 0) g_nonce = x;
        }
    }

    if (GetPrivateProfileStringA("Peer", "PeerName", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            strncpy(g_peerNameA, v, sizeof(g_peerNameA) - 1);
            g_peerNameA[sizeof(g_peerNameA) - 1] = 0;
            g_peerNameAuto = false;
        }
    }

    g_discoverPort = 3099;
    if (GetPrivateProfileStringA("Peer", "DiscoverPort", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (!is_auto_val(v)) {
            int dp = atoi(v);
            if (dp >= 1025 && dp <= 65535) g_discoverPort = (WORD)dp;
        }
    }
    g_peerDiscPort = g_discoverPort;

    // fixed session key derived from nonce (both peers share config)
    for (int i = 0; i < 16; i++) {
        g_key.ab[i] = (BYTE)((g_nonce >> ((i % 8) * 8)) & 0xFF);
    }
    g_diagHooks            = (GetPrivateProfileIntA("Debug", "DiagHooks", 0, path) != 0);
    g_verboseLog           = (GetPrivateProfileIntA("Debug", "VerboseLog", 0, path) != 0);
    g_coopAutoSummon       = (GetPrivateProfileIntA("Coop", "AutoSummon", 1, path) != 0);
    g_coopHideGlow         = (GetPrivateProfileIntA("Coop", "HidePhantomGlow", 1, path) != 0);
    g_coopNoMpFogWalls     = (GetPrivateProfileIntA("Coop", "NoMpFogWalls", 1, path) != 0);
    g_coopNoAreaKick       = (GetPrivateProfileIntA("Coop", "NoAreaLeaveKick", 1, path) != 0);
    g_coopEstus            = (GetPrivateProfileIntA("Coop", "SeamlessEstus", 1, path) != 0);
    g_coopPhantomSound     = (GetPrivateProfileIntA("Coop", "RestorePhantomSound", 1, path) != 0);
    g_coopBonfire          = (GetPrivateProfileIntA("Coop", "CoopBonfire", 1, path) != 0);
    g_coopBonfireSync      = (GetPrivateProfileIntA("Coop", "BonfireSyncBoth", 1, path) != 0);
    g_coopStarterSoapstone = (GetPrivateProfileIntA("Coop", "StarterSoapstone", 1, path) != 0);
    g_coopAsylum           = (GetPrivateProfileIntA("Coop", "AsylumCoop", 1, path) != 0);
    g_coopAllowHollow      = (GetPrivateProfileIntA("Coop", "AllowHollowSummon", 1, path) != 0);
    g_coopNoBossKick       = (GetPrivateProfileIntA("Coop", "NoBossClearKick", 1, path) != 0);
    g_coopFourPlayer       = (GetPrivateProfileIntA("Coop", "FourPlayerCoop", 1, path) != 0);

    // B2c-142: RoomCode isolation (derives g_nonce, g_key, g_roomTopic, g_beaconKey, g_muxMacKey)
    g_roomCode[0] = 0;
    if (GetPrivateProfileStringA("Peer", "RoomCode", "", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (v[0] && !is_auto_val(v)) {
            strncpy(g_roomCode, v, sizeof(g_roomCode) - 1);
            g_roomCode[sizeof(g_roomCode) - 1] = 0;
            xlp_derive_room_keys(g_roomCode, &g_nonce, &g_key);
        }
    }
    g_wanEnabled = (GetPrivateProfileIntA("WAN", "EnableWan", 1, path) != 0);
    if (GetPrivateProfileStringA("WAN", "SignalUrl", "https://ntfy.sh", g_signalUrl, sizeof(g_signalUrl), path)) {
        char *v = trim_ws(g_signalUrl);
        if (!v[0]) strcpy(g_signalUrl, "https://ntfy.sh");
    }
    // Voice & Avatar config
    g_voiceEnabled = (GetPrivateProfileIntA("Voice", "EnableVoice", 1, path) != 0);
    InterlockedExchange(&g_voiceMuted, GetPrivateProfileIntA("Voice", "StartMuted", 0, path) ? 1 : 0);
    if (GetPrivateProfileStringA("Voice", "VoiceKey", "T", buf, sizeof(buf), path)) {
        char *v = trim_ws(buf);
        if (v[0] && v[1] == 0) {
            unsigned char c = (unsigned char)v[0];
            if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
            g_voiceVk = (int)c;
        } else if (v[0] == '0' && (v[1] == 'x' || v[1] == 'X')) {
            int vk = (int)strtol(v, NULL, 16);
            if (vk > 0 && vk < 256) g_voiceVk = vk;
        }
    }
    if (GetPrivateProfileStringA("Voice", "VoiceVolume", "1.0", buf, sizeof(buf), path)) {
        float fv = (float)atof(trim_ws(buf));
        if (fv >= 0.0f && fv <= 2.5f) g_voiceVolume = fv;
    }
    GetPrivateProfileStringA("Voice", "AvatarPath", "coop_avatar.png", g_voiceAvatarPath, sizeof(g_voiceAvatarPath), path);
    // Seed static PeerIP into g_peers[0] if explicit manual IP mode
    if (!g_autoDiscover && g_peerIp.s_addr != 0) {
        memset(g_peers, 0, sizeof(g_peers));
        g_peers[0].active = true;
        g_peers[0].route = ROUTE_LAN;
        g_peers[0].ip = g_peerIp;
        g_peers[0].virtualIna = g_peerIp;
        g_peers[0].port = g_peerPort;
        g_peers[0].xuid = g_peerXuid;
        strncpy(g_peers[0].name, g_peerNameA, 15);
        g_peers[0].lastSeenTick = GetTickCount();
        g_peers[0].gen = 1;
    }
}

// B2c-139/142: race-free stride-4 AutoPort (slots 0..3 for up to 4 same-PC instances)
static bool probe_udp_port_free(WORD port) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;
    BOOL excl = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof(excl));
    sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = g_listenIp.s_addr ? g_listenIp.s_addr : htonl(INADDR_ANY);
    sin.sin_port = htons(port);
    bool ok = (bind(s, (const sockaddr *)&sin, sizeof(sin)) == 0);
    closesocket(s);
    return ok;
}

static bool probe_slot_ports_free(int slot) {
    WORD base = (WORD)(3074 + slot);
    const WORD ports[] = {
        base,                // 10011 -> 3074..3077
        (WORD)(base + 4),    // 6004  -> 3078..3081
        (WORD)(3084 + slot), // 10010 -> 3084..3087
        (WORD)(3104 + slot), // 6001  -> 3104..3107
        (WORD)(3108 + slot), // 6002  -> 3108..3111
        (WORD)(3520 + slot), // BonfireSync -> 3520..3523
        (WORD)(3524 + slot), // Voice/Avatar -> 3524..3527
    };
    for (unsigned i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
        if (!probe_udp_port_free(ports[i])) return false;
    }
    return true;
}

static bool try_claim_slot(int slot) {
    char mname[64];
    _snprintf_s(mname, sizeof(mname), _TRUNCATE, "Local\\xlivelite_slot_%d", slot);
    HANDLE h = CreateMutexA(NULL, FALSE, mname);
    if (h && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        return false;
    }
    if (!probe_slot_ports_free(slot)) {
        if (h) CloseHandle(h);
        return false;
    }
    g_slotMutex = h;
    return true;
}

static void resolve_auto_port() {
    if (g_listenPortAuto) {
        bool claimed = false;
        for (int s = 0; s < 4; s++) {
            if (try_claim_slot(s)) {
                g_portSlot = s;
                g_listenPort = (WORD)(3074 + s);
                claimed = true;
                break;
            }
        }
        if (!claimed) {
            logf("AUTOPORT: all 4 slots 3074..3077 busy; falling back to 3077 (B2c-142)");
            g_portSlot = 3;
            g_listenPort = 3077;
        }
    } else {
        g_portSlot = (int)xlp_slot_from_port(g_listenPort);
        if (g_listenPort >= 3074 && g_listenPort <= 3077) {
            char mname[64];
            _snprintf_s(mname, sizeof(mname), _TRUNCATE, "Local\\xlivelite_slot_%d", g_portSlot);
            g_slotMutex = CreateMutexA(NULL, FALSE, mname);
        }
    }

    if (g_peerPortAuto) {
        if (g_autoDiscover) {
            g_peerPort = 3074;
        } else {
            bool peerIsLoopback = ((ntohl(g_peerIp.s_addr) >> 24) == 127);
            if (peerIsLoopback) g_peerPort = (g_listenPort == 3074) ? 3075 : 3074;
            else g_peerPort = g_listenPortAuto ? 3074 : g_listenPort;
        }
    }
    InterlockedExchange(&g_peerPortAtomic, (LONG)g_peerPort);
}

static ULONGLONG fnv1a_64(const BYTE *data, size_t len, ULONGLONG h) {
    for (size_t i = 0; i < len; i++) {
        h ^= (ULONGLONG)data[i];
        h *= 0x00000100000001B3ULL;
    }
    return h;
}

static void resolve_auto_identity() {
    char compA[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD lenA = sizeof(compA);
    if (!GetComputerNameA(compA, &lenA) || lenA == 0) {
        strcpy(compA, "Player");
    }

    // B2c-142: Preserve existing Dark Souls PTDE save profiles BEFORE falling back to computer name!
    if (g_nameAuto) {
        char existing[16] = {0};
        if (xlp_find_existing_save_profile(existing)) {
            strcpy(g_myName, existing);
            logf("PROFILE preserved existing save profile: %s (B2c-142)", g_myName);
        } else {
            char clean[16];
            int n = 0;
            for (int i = 0; compA[i] && n < 15; i++) {
                if (xlp_is_safe_name_char((unsigned char)compA[i])) clean[n++] = compA[i];
            }
            clean[n] = 0;
            if (n == 0) {
                _snprintf_s(g_myName, sizeof(g_myName), _TRUNCATE, "Player%d", g_portSlot + 1);
            } else if (g_portSlot == 0) {
                strcpy(g_myName, clean);
            } else {
                if (n > 13) n = 13;
                clean[n] = 0;
                _snprintf_s(g_myName, sizeof(g_myName), _TRUNCATE, "%s_%d", clean, g_portSlot + 1);
            }
            xlp_claim_profile_mutex(g_myName);
            logf("PROFILE created new profile name: %s (no existing saves found, B2c-142)", g_myName);
        }
    } else {
        xlp_sanitize_name(g_myName, 15);
        xlp_claim_profile_mutex(g_myName);
    }

    // Deterministic XUID from (profileName + "@" + ComputerNameW) — order-independent across same-PC instances
    ULONGLONG h = 0xCBF29CE484222325ULL;
    h = fnv1a_64((const BYTE *)g_myName, strlen(g_myName), h);
    h = fnv1a_64((const BYTE *)"@", 1, h);
    WCHAR compW[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD lenW = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(compW, &lenW) && lenW > 0) {
        h = fnv1a_64((const BYTE *)compW, (size_t)lenW * sizeof(WCHAR), h);
    } else {
        h = fnv1a_64((const BYTE *)compA, strlen(compA), h);
    }
    h ^= h >> 33; h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33; h *= 0xC4CEB9FE1A85EC53ULL;
    h ^= h >> 33;

    DWORD lo32 = (DWORD)((h ^ (h >> 32)) & 0xFFFFFFFFULL);
    if (lo32 == 0 || lo32 == 0xFFFFFFFFU) lo32 ^= 0x5A5A5A5AU;

    if (g_xuidAuto) {
        g_myXuid = 0x1122334400000000ULL | (ULONGLONG)lo32;
    }
    if (g_peerXuidAuto) {
        g_peerXuid = g_myXuid ^ 0x0000000000A5A5A5ULL;
    }
}

static IN_ADDR xlan_probe_local_ip_for(IN_ADDR dstIp) {
    IN_ADDR res = {0};
    SOCKET p = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (p == INVALID_SOCKET) return res;
    sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = dstIp;
    dst.sin_port = htons(g_discoverPort);
    if (connect(p, (const sockaddr *)&dst, sizeof(dst)) == 0) {
        sockaddr_in loc;
        int len = sizeof(loc);
        if (getsockname(p, (sockaddr *)&loc, &len) == 0 && loc.sin_family == AF_INET) {
            res = loc.sin_addr;
        }
    }
    closesocket(p);
    return res;
}

static bool xlan_is_rfc1918(IN_ADDR a) {
    BYTE b1 = a.S_un.S_un_b.s_b1, b2 = a.S_un.S_un_b.s_b2;
    return (b1 == 10) || (b1 == 192 && b2 == 168) || (b1 == 172 && b2 >= 16 && b2 <= 31);
}

static void xlan_collect_ifaces(SOCKET s, IN_ADDR outBcasts[32], int *outNumBcasts,
                                IN_ADDR outLocalIps[32], int *outNumLocals,
                                IN_ADDR *bestLocalOut) {
    int nb = 0, nl = 0;
    IN_ADDR best = {0};
    INTERFACE_INFO ifList[32];
    DWORD cb = 0;
    if (WSAIoctl(s, SIO_GET_INTERFACE_LIST, NULL, 0, ifList, sizeof(ifList), &cb, NULL, NULL) == 0) {
        int count = (int)(cb / sizeof(INTERFACE_INFO));
        for (int i = 0; i < count; i++) {
            u_long fl = ifList[i].iiFlags;
            if (!(fl & IFF_UP) || (fl & IFF_LOOPBACK)) continue;
            if (ifList[i].iiAddress.Address.sa_family != AF_INET) continue;
            DWORD ip   = ifList[i].iiAddress.AddressIn.sin_addr.s_addr;
            DWORD mask = ifList[i].iiNetmask.AddressIn.sin_addr.s_addr;
            if (ip == 0 || ip == INADDR_NONE) continue;

            if (outLocalIps && nl < 32) {
                bool dupL = false;
                for (int j = 0; j < nl; j++) { if (outLocalIps[j].s_addr == ip) { dupL = true; break; } }
                if (!dupL) outLocalIps[nl++].s_addr = ip;
            }
            IN_ADDR ipA; ipA.s_addr = ip;
            if (!best.s_addr || (!xlan_is_rfc1918(best) && xlan_is_rfc1918(ipA))) {
                best = ipA;
            }
            if ((fl & IFF_BROADCAST) && outBcasts && nb < 32 && mask != 0) {
                DWORD bc = (ip & mask) | (~mask);
                if (bc != 0 && bc != INADDR_BROADCAST) {
                    bool dupB = false;
                    for (int j = 0; j < nb; j++) { if (outBcasts[j].s_addr == bc) { dupB = true; break; } }
                    if (!dupB) outBcasts[nb++].s_addr = bc;
                }
            }
        }
    }
    if (outNumBcasts) *outNumBcasts = nb;
    if (outNumLocals) *outNumLocals = nl;
    if (bestLocalOut && best.s_addr) *bestLocalOut = best;
}

static void xlan_seed_initial_local_ip() {
    IN_ADDR best = {0};
    if (g_listenIp.s_addr != 0) {
        best = g_listenIp;
    } else if (!g_autoDiscover && g_peerIp.s_addr != 0) {
        best = xlan_probe_local_ip_for(g_peerIp);
    } else {
        IN_ADDR testNet; testNet.s_addr = inet_addr("192.0.2.1");
        IN_ADDR r = xlan_probe_local_ip_for(testNet);
        if (r.s_addr != 0 && (ntohl(r.s_addr) >> 24) != 127) {
            best = r;
        } else {
            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (s != INVALID_SOCKET) {
                IN_ADDR bcasts[32], locals[32];
                xlan_collect_ifaces(s, bcasts, NULL, locals, NULL, &best);
                closesocket(s);
            }
        }
    }
    if (!best.s_addr) best.s_addr = htonl(INADDR_LOOPBACK);
    peer_cs_ensure();
    EnterCriticalSection(&g_peerCS);
    g_localLanIp = best;
    LeaveCriticalSection(&g_peerCS);
}

// B2c-139: XLAN v1 UDP LAN auto-discovery protocol
#pragma pack(push, 1)
struct XlanPkt {
    char      magic[4];    // "XLAN"
    BYTE      version;     // 1
    BYTE      flags;       // 0 = probe/beacon, 1 = unicast reply
    WORD      listenPort;  // sender's g_listenPort (LE host order)
    ULONGLONG nodeId;      // unique per-process non-zero ID
    ULONGLONG xuid;        // sender's g_myXuid
    ULONGLONG nonce;       // sender's g_nonce (LAN room filter)
    char      name[16];    // sender's g_myName (NUL-terminated)
};
#pragma pack(pop)
static_assert(sizeof(XlanPkt) == 48, "XlanPkt size mismatch");

enum { XLAN_FLAG_PROBE = 0, XLAN_FLAG_REPLY = 1 };

static ULONGLONG xlan_make_node_id() {
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    ULONGLONG x = (ULONGLONG)qpc.QuadPart
                ^ ((ULONGLONG)GetCurrentProcessId() << 32)
                ^ ((ULONGLONG)GetCurrentThreadId() << 16)
                ^ (ULONGLONG)GetTickCount()
                ^ __rdtsc();
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    x = x ^ (x >> 31);
    return x ? x : 1ULL;
}

static void xlan_fill_pkt(XlanPkt *p, ULONGLONG myNodeId, BYTE flags, ULONGLONG myNonce) {
    memset(p, 0, sizeof(*p));
    memcpy(p->magic, "XLAN", 4);
    p->version    = 1;
    p->flags      = flags;
    p->listenPort = g_listenPort;
    p->nodeId     = myNodeId;
    p->xuid       = g_myXuid;
    p->nonce      = myNonce;
    strncpy(p->name, g_myName, sizeof(p->name) - 1);
    p->name[sizeof(p->name) - 1] = 0;
}

static void xlan_send_to(SOCKET s, const XlanPkt *pkt, DWORD ipNetOrder, WORD portHostOrder) {
    sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = ipNetOrder;
    dst.sin_port = htons(portHostOrder);
    sendto(s, (const char *)pkt, (int)sizeof(*pkt), 0, (const sockaddr *)&dst, sizeof(dst));
}

static DWORD WINAPI xlan_thread_proc(LPVOID) {
    if (!g_myNodeId) g_myNodeId = xlan_make_node_id();
    const ULONGLONG myNodeId = g_myNodeId;
    const WORD portBase = g_discoverPort; // 3099..3096 for slots 0..3
    const WORD preferredPort = xlp_disc_port(portBase, g_portSlot);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) {
        logf("XLAN socket() failed err=%d (B2c-142)", WSAGetLastError());
        return 0;
    }
    BOOL yes = TRUE;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&yes, sizeof(yes));
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));
    disable_udp_connreset(s);
    u_long nb = 1;
    ioctlsocket(s, FIONBIO, &nb);

    WORD boundPort = 0;
    for (int i = 0; i < 4; i++) {
        WORD tryP = (i == 0) ? preferredPort : xlp_disc_port(portBase, i);
        sockaddr_in b; memset(&b, 0, sizeof(b));
        b.sin_family = AF_INET;
        b.sin_addr.s_addr = INADDR_ANY;
        b.sin_port = htons(tryP);
        if (bind(s, (const sockaddr *)&b, sizeof(b)) == 0) {
            boundPort = tryP;
            break;
        }
    }
    if (!boundPort) {
        logf("XLAN bind failed on 3099..3096 err=%d (B2c-142)", WSAGetLastError());
        closesocket(s);
        return 0;
    }

    IN_ADDR bcasts[32], localIps[32];
    int nBcasts = 0, nLocals = 0;
    xlan_collect_ifaces(s, bcasts, &nBcasts, localIps, &nLocals, NULL);
    logf("XLAN started boundPort=%u listenPort=%u nodeId=%016llX bcastIfaces=%d localIfaces=%d (B2c-142)",
         (unsigned)boundPort, (unsigned)g_listenPort, myNodeId, nBcasts, nLocals);

    DWORD lastProbeTick  = 0;
    DWORD lastIfScanTick = GetTickCount();
    LONG  mismatchLogCnt = 0;

    while (!InterlockedCompareExchange(&g_discStop, 0, 0)) {
        DWORD now = GetTickCount();
        if ((now - lastIfScanTick) >= 8000u) {
            xlan_collect_ifaces(s, bcasts, &nBcasts, localIps, &nLocals, NULL);
            lastIfScanTick = now;
        }

        PeerTableSnapshot snap;
        peer_get_table_snapshot(&snap);
        DWORD interval = (snap.activeCount > 0) ? 2000u : 500u;
        if (lastProbeTick == 0 || (now - lastProbeTick) >= interval) {
            XlanPkt probe;
            xlan_fill_pkt(&probe, myNodeId, XLAN_FLAG_PROBE, snap.nonce);
            xlan_send_to(s, &probe, INADDR_BROADCAST, portBase);
            for (int i = 0; i < nBcasts; i++) xlan_send_to(s, &probe, bcasts[i].s_addr, portBase);
            DWORD lo = htonl(INADDR_LOOPBACK);
            for (int si = 0; si < 4; si++) {
                WORD dp = xlp_disc_port(portBase, si);
                if (dp != boundPort) xlan_send_to(s, &probe, lo, dp);
            }
            for (int i = 0; i < MAX_PEERS; i++) {
                const PeerSlot &ps = snap.peers[i];
                if (ps.active && ps.route == ROUTE_LAN && ps.ip.s_addr && ps.ip.s_addr != lo) {
                    xlan_send_to(s, &probe, ps.ip.s_addr, ps.discPort ? ps.discPort : portBase);
                }
            }
            lastProbeTick = now;
        }

        fd_set rfds; FD_ZERO(&rfds); FD_SET(s, &rfds);
        timeval tv = {0, 100000};
        if (select(0, &rfds, NULL, NULL, &tv) <= 0 || !FD_ISSET(s, &rfds)) continue;

        for (int burst = 0; burst < 16; burst++) {
            XlanPkt rx; sockaddr_in from; int fromLen = sizeof(from);
            int r = recvfrom(s, (char *)&rx, sizeof(rx), 0, (sockaddr *)&from, &fromLen);
            if (r <= 0) { if (WSAGetLastError() == WSAECONNRESET) continue; break; }
            if (r != (int)sizeof(XlanPkt)) continue;
            if (memcmp(rx.magic, "XLAN", 4) != 0 || rx.version != 1) continue;
            if (rx.nodeId == 0 || rx.nodeId == myNodeId) continue;
            if (rx.listenPort < 1024 || rx.listenPort > 65500) continue;
            if (from.sin_family != AF_INET || from.sin_addr.s_addr == 0 || from.sin_addr.s_addr == INADDR_NONE) continue;
            rx.name[15] = 0;
            // B2c-140: sanitize peer name so DLTaggedTextProcessor (#/tag chars) can never DL_PANIC
            for (int ni = 0; ni < 15 && rx.name[ni]; ni++) {
                unsigned char c = (unsigned char)rx.name[ni];
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-')) {
                    rx.name[ni] = '_';
                }
            }

            if (rx.nonce != snap.nonce) {
                if (++mismatchLogCnt <= 5) {
                    char fip[16]; fmt_ip(from.sin_addr, fip);
                    logf("XLAN ignored peer %s:%u (room/nonce mismatch) (B2c-142)", fip, (unsigned)rx.listenPort);
                }
                continue;
            }

            if (rx.flags == XLAN_FLAG_PROBE) {
                XlanPkt reply;
                xlan_fill_pkt(&reply, myNodeId, XLAN_FLAG_REPLY, snap.nonce);
                sendto(s, (const char *)&reply, (int)sizeof(reply), 0, (const sockaddr *)&from, sizeof(from));
            }

            bool isSamePc = ((ntohl(from.sin_addr.s_addr) >> 24) == 127);
            if (!isSamePc) {
                for (int li = 0; li < nLocals; li++) {
                    if (localIps[li].s_addr == from.sin_addr.s_addr) { isSamePc = true; break; }
                }
            }
            IN_ADDR effPeerIp = from.sin_addr;
            if (isSamePc) effPeerIp.s_addr = htonl(INADDR_LOOPBACK);
            IN_ADDR effVirt = isSamePc ? xlp_make_virt_loopback_ip(rx.listenPort) : effPeerIp;
            IN_ADDR locIp = g_listenIp.s_addr ? g_listenIp : xlan_probe_local_ip_for(effPeerIp);

            DWORD rxTick = GetTickCount();
            bool changed = false;
            int idx = -1;
            LONG newGen = 0;
            char effName[16]; memset(effName, 0, sizeof(effName));
            if (rx.name[0] && strcmp(rx.name, g_myName) != 0) strncpy(effName, rx.name, 15);
            else _snprintf_s(effName, 16, _TRUNCATE, "Player%d", (int)xlp_slot_from_port(rx.listenPort) + 1);
            ULONGLONG effXuid = (rx.xuid && rx.xuid != g_myXuid) ? rx.xuid : (g_myXuid ^ (0xA5A5A5ULL + rx.listenPort));

            EnterCriticalSection(&g_peerCS);
            for (int i = 0; i < MAX_PEERS; i++) {
                if (g_peers[i].active && (g_peers[i].nodeId == rx.nodeId || (effXuid != 0 && g_peers[i].xuid == effXuid))) { idx = i; break; }
            }
            if (idx < 0) {
                for (int i = 0; i < MAX_PEERS; i++) {
                    if (g_peers[i].active && g_peers[i].ip.s_addr == effPeerIp.s_addr && g_peers[i].port == rx.listenPort) { idx = i; break; }
                }
            }
            if (idx < 0) {
                for (int i = 0; i < MAX_PEERS; i++) {
                    if (!g_peers[i].active) { idx = i; break; }
                }
            }
            if (idx < 0) {
                DWORD oldest = 0;
                for (int i = 0; i < MAX_PEERS; i++) {
                    DWORD age = rxTick - g_peers[i].lastSeenTick;
                    if (age > 15000u && age > oldest) { oldest = age; idx = i; }
                }
            }
            if (idx >= 0) {
                PeerSlot &p = g_peers[idx];
                bool isNew = !p.active;
                bool epChanged = (p.route != ROUTE_LAN) || (p.ip.s_addr != effPeerIp.s_addr) || (p.port != rx.listenPort);
                bool idChanged = (p.xuid != effXuid) || (strncmp(p.name, effName, 16) != 0);
                bool restarted = (p.nodeId != 0 && p.nodeId != rx.nodeId);
                p.lastSeenTick = rxTick;
                p.lastLanTick = rxTick;
                p.discPort = ntohs(from.sin_port);
                if (isNew || epChanged || idChanged || restarted) {
                    p.active = true;
                    p.route = ROUTE_LAN;
                    p.ip = effPeerIp;
                    p.virtualIna = effVirt;
                    p.port = rx.listenPort;
                    p.xuid = effXuid;
                    memcpy(p.name, effName, 16); p.name[15] = 0;
                    p.nodeId = rx.nodeId;
                    if (locIp.s_addr) g_localLanIp = locIp;
                    p.gen = ++g_peerGen;
                    newGen = p.gen;
                    changed = true;
                    xlp_sync_primary_peer_locked();
                }
            }
            LeaveCriticalSection(&g_peerCS);

            if (changed && idx >= 0) {
                char pip[16], vip[16], lip[16];
                fmt_ip(effPeerIp, pip); fmt_ip(effVirt, vip); fmt_ip(locIp, lip);
                logf("XLAN peer[%d] discovered gen=%ld wire=%s:%u virt=%s xuid=%llX name=%s localLanIP=%s (B2c-142)",
                     idx, (long)newGen, pip, (unsigned)rx.listenPort, vip, effXuid, effName, lip);
            }
        }
    }
    closesocket(s);
    logf("XLAN thread exiting (B2c-142)");
    return 0;
}

// v1.9: bypass the multiplayer-usability gate in DATA.exe's goods
// evaluator (0xED6A60). For multiplayer consumables (ids 100/101/102/
// 103/109/111/113/114) it derives flagF from E66200 (local player
// network-ID validity: [PlayerIns+0x284] <= 999999) and flag1B from
// bit5 of [PlayerIns+0x200], then fails the whole evaluation if either
// is zero (cmp/je pairs at 0xED7018/0xED701D and 0xED701F/0xED7024).
// Characters that never went through the Oscar soapstone registration
// (or whose network ID is unassigned this session) always fail here,
// so the White Sign Soapstone can never be used. NOP-ing the two fail
// branches (74 56 / 74 4F -> 90 90) makes the evaluator ignore both
// flags; all other ~17 condition flags still apply. Byte-verified.
// Analysis: reports/SUB_SOAPSTONE_CHECKS.md sections 2-3.
static void apply_mp_gate_patch() {
    // v1.11: also bypass the soul-sign send eligibility block
    // (0xFCB320: condition-185 check, E66200 result, ChrIns+0x200 bit5)
    // and force E66200 (player network-ID validity) true globally.
    // Placement reached NO network API at all before this: the send
    // path was silently skipped by these gates. Byte-verified.
    struct GatePatch { DWORD va; int len; BYTE orig[8]; BYTE repl[8]; const char *name; };
    static const GatePatch kPatches[] = {
        {0x00ED701D, 2, {0x74, 0x56}, {0x90, 0x90}, "ED6A60 flagF je"},
        {0x00ED7024, 2, {0x74, 0x4F}, {0x90, 0x90}, "ED6A60 flag1B je"},
        {0x00E66200, 3, {0x8B, 0x49, 0x3C}, {0xB0, 0x01, 0xC3}, "E66200 force-true"},
        {0x00FCB56F, 6, {0x0F, 0x84, 0x16, 0x02, 0x00, 0x00}, {0x90, 0x90, 0x90, 0x90, 0x90, 0x90}, "FCB320 cond185 je"},
        {0x00FCB594, 2, {0x74, 0x21}, {0x90, 0x90}, "FCB320 flagF je"},
        {0x00FCB598, 2, {0x74, 0x1D}, {0x90, 0x90}, "FCB320 flag1B je"},
        {0x00FCB526, 6, {0x0F, 0x84, 0x5F, 0x02, 0x00, 0x00}, {0x90, 0x90, 0x90, 0x90, 0x90, 0x90}, "FCB320 B4F je"},
        {0x00FCB53F, 6, {0x0F, 0x85, 0x46, 0x02, 0x00, 0x00}, {0x90, 0x90, 0x90, 0x90, 0x90, 0x90}, "FCB320 ChrType jne"},
        {0x00FCB557, 6, {0x0F, 0x85, 0x2E, 0x02, 0x00, 0x00}, {0x90, 0x90, 0x90, 0x90, 0x90, 0x90}, "FCB320 vow jne"},
        {0x00FCB5B0, 2, {0x7C, 0x05}, {0x90, 0x90}, "FCB320 IDlookup jl"},
        {0x00FCB5FF, 2, {0x74, 0x16}, {0x90, 0x90}, "FCB320 mode!=3 je"},
        {0x00ED6A84, 7, {0x0F, 0xB6, 0x88, 0x4D, 0x0B, 0x00, 0x00}, {0xB1, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90}, "ED6A60 B4D force"},
        {0x00F2719E, 6, {0x0F, 0x84, 0x0E, 0x01, 0x00, 0x00}, {0x90, 0x90, 0x90, 0x90, 0x90, 0x90}, "F27170 B4E early-out je"},
        {0x00F272BF, 2, {0x74, 0x4E}, {0x90, 0x90}, "F27170 B4E second je"},
        // B2a: FPS-drop flag setter in accumulator 0x1038680. Rolling
        // 30-bucket average <= 15.0 FPS sets scene+0xFC (sticky), which
        // F27170 turns into OnFpsDisconnection -> kick to title offline.
        // NOP the setter so the flag is never set (both 50530 boot and
        // 20001017 in-game dialogs derive from it). Byte-verified.
        {0x010388D3, 4, {0xC6, 0x47, 0x0C, 0x01}, {0x90, 0x90, 0x90, 0x90}, "1038680 FPS-drop flag setter (scene+FC)"},
    };
    for (unsigned i = 0; i < sizeof(kPatches) / sizeof(kPatches[0]); i++) {
        const GatePatch &gp = kPatches[i];
        BYTE *p = (BYTE *)(ULONG_PTR)gp.va;
        bool match = true;
        for (int k = 0; k < gp.len; k++) {
            if (p[k] != gp.orig[k]) match = false;
        }
        if (!match) {
            logf("mp gate patch SKIP %s at %08X: bytes %02X %02X %02X", gp.name,
                 (unsigned)gp.va, p[0], p[1], p[2]);
            continue;
        }
        DWORD oldProt = 0;
        if (!VirtualProtect(p, gp.len, PAGE_EXECUTE_READWRITE, &oldProt)) {
            logf("mp gate patch VirtualProtect FAILED %s at %08X err=%lu", gp.name,
                 (unsigned)gp.va, GetLastError());
            continue;
        }
        for (int k = 0; k < gp.len; k++) p[k] = gp.repl[k];
        DWORD dummy = 0;
        VirtualProtect(p, gp.len, oldProt, &dummy);
        FlushInstructionCache(GetCurrentProcess(), p, gp.len);
        logf("mp gate patch applied %s at %08X", gp.name, (unsigned)gp.va);
    }
}

// B2c-135: seamless Co-op .text byte patches (byte-verified against DATA.exe, zero hooks).
static void apply_coop_seamless_patches() {
    struct SeamlessPatch { DWORD va; int len; BYTE orig[12]; BYTE repl[12]; bool enabled; const char *name; };
    const SeamlessPatch kPatches[] = {
        {0x00F90DE4, 4, {0x50, 0x0D, 0xF9, 0x00}, {0x42, 0x0D, 0xF9, 0x00}, g_coopHideGlow, "F90D30 jmptbl[1] White/Sunbro->Human"},
        {0x00F90E7D, 1, {0x01}, {0x00}, g_coopHideGlow, "F90E40 bytetbl[1] White isGhost->Human"},
        {0x00D92770, 3, {0x83, 0xEC, 0x18}, {0x31, 0xC0, 0xC3}, g_coopNoMpFogWalls, "GetMultiWallNum return 0 (no MP fog walls)"},
        {0x00F28CE1, 6, {0x8B, 0x35, 0x4C, 0xFE, 0x3D, 0x01}, {0xEB, 0x2A, 0x90, 0x90, 0x90, 0x90}, g_coopNoAreaKick, "F281C0 area-change skip LeaveSession+ECAA70"},
        {0x01341B2D, 1, {0x01}, {0x00}, g_coopPhantomSound, "ECDF50 table[1] WhitePhantom sound bank g->c"},
        {0x00E9342C, 1, {0x00}, {0x02}, g_coopPhantomSound, "E93320 bt1[0] WhitePhantom armor material +28A"},
        {0x00E93448, 1, {0x00}, {0x02}, g_coopPhantomSound, "E93320 bt2[0] WhitePhantom body material +28C"},
        {0x00D81784, 5, {0xE8, 0x87, 0x1B, 0xFD, 0xFF}, {0x31, 0xC0, 0x90, 0x90, 0x90}, g_coopBonfire, "D80950 Bonfire IsMultiplayer -> 0"},
        {0x00DD9DF9, 5, {0x80, 0xFB, 0x03, 0x75, 0x7D}, {0x90, 0x90, 0x90, 0x90, 0x90}, g_coopAllowHollow, "DD9D60 allow Hollow host to accept signs"},
        {0x00DDC189, 10, {0xC7,0x86,0x64,0x01,0x00,0x00,0x02,0x00,0x00,0x00}, {0xC7,0x86,0x64,0x01,0x00,0x00,0x03,0x00,0x00,0x00}, g_coopFourPlayer, "DDBEB0 SosSignMan maxWhitePhantoms 2->3"},
        {0x00DDD9B1, 3, {0x83, 0xE0, 0xFA}, {0x83, 0xE0, 0xFB}, g_coopFourPlayer, "DDD920 keep White Sign bit0 set"},
    };
    for (unsigned i = 0; i < sizeof(kPatches) / sizeof(kPatches[0]); i++) {
        const SeamlessPatch &sp = kPatches[i];
        if (!sp.enabled) continue;
        BYTE *p = (BYTE *)(ULONG_PTR)sp.va;
        bool match = true;
        for (int k = 0; k < sp.len; k++) {
            if (p[k] != sp.orig[k]) match = false;
        }
        if (!match) {
            logf("coop seamless patch SKIP %s at %08X: bytes %02X %02X %02X (B2c-135)", sp.name,
                 (unsigned)sp.va, p[0], p[1], p[2]);
            continue;
        }
        DWORD oldProt = 0;
        if (!VirtualProtect(p, sp.len, PAGE_EXECUTE_READWRITE, &oldProt)) {
            logf("coop seamless patch VirtualProtect FAILED %s at %08X err=%lu (B2c-135)", sp.name,
                 (unsigned)sp.va, GetLastError());
            continue;
        }
        for (int k = 0; k < sp.len; k++) p[k] = sp.repl[k];
        DWORD dummy = 0;
        VirtualProtect(p, sp.len, oldProt, &dummy);
        FlushInstructionCache(GetCurrentProcess(), p, sp.len);
        logf("coop seamless patch applied %s at %08X (B2c-135)", sp.name, (unsigned)sp.va);
    }
}

// B2c-41: spawn-visibility gate patches (byte-verified, interior-jump-free).
// C14020 (db+0x40/db+0x54 nonzero suppressor) -> always return 0.
// DDD760 type0 -> always allow (mov al,1; ret) for edi==0, else fall through.
static void apply_spawn_gate_patches() {
    struct SpawnPatch { DWORD va; int len; const BYTE *orig; const BYTE *repl; const char *name; };
    static const BYTE kOrigC14020[30] = {0xA1,0x24,0x08,0x3E,0x01,0x8B,0x88,0x38,0x0B,0x00,0x00,0x32,0xC0,0x83,0x79,0x40,0x00,0x74,0x02,0xB0,0x01,0x83,0x79,0x54,0x00,0x74,0x02,0xB0,0x01,0xC3};
    static const BYTE kReplC14020[30] = {0x33,0xC0,0xC3,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90};
    static const BYTE kOrigDDD760[13] = {0x83,0xEC,0x24,0x8B,0x41,0x28,0x8B,0x51,0x1C,0x89,0x44,0x24,0x04};
    static const BYTE kReplDDD760[13] = {0x83,0xFF,0x00,0x75,0x08,0xB0,0x01,0xC3,0x90,0x90,0x90,0x90,0x90};
    static const SpawnPatch kPatches[] = {
        {0x00C14020, 30, kOrigC14020, kReplC14020, "C14020 suppressor -> 0"},
        {0x00DDD760, 13, kOrigDDD760, kReplDDD760, "DDD760 type0 -> allow"},
    };
    for (unsigned i = 0; i < sizeof(kPatches) / sizeof(kPatches[0]); i++) {
        const SpawnPatch &sp = kPatches[i];
        BYTE *p = (BYTE *)(ULONG_PTR)sp.va;
        bool match = true;
        for (int k = 0; k < sp.len; k++) {
            if (p[k] != sp.orig[k]) match = false;
        }
        if (!match) {
            logf("spawn gate patch SKIP %s at %08X: bytes %02X %02X %02X", sp.name, (unsigned)sp.va, p[0], p[1], p[2]);
            continue;
        }
        DWORD oldProt = 0;
        if (!VirtualProtect(p, sp.len, PAGE_EXECUTE_READWRITE, &oldProt)) {
            logf("spawn gate patch VirtualProtect FAILED %s at %08X err=%lu", sp.name, (unsigned)sp.va, GetLastError());
            continue;
        }
        for (int k = 0; k < sp.len; k++) p[k] = sp.repl[k];
        DWORD dummy = 0;
        VirtualProtect(p, sp.len, oldProt, &dummy);
        FlushInstructionCache(GetCurrentProcess(), p, sp.len);
        logf("spawn gate patch applied %s at %08X", sp.name, (unsigned)sp.va);
    }
}

// ECAD00 entry hook (diagnostic v1.14): logs GD fields + NetMan state
// at every sign-advertise attempt so the exact failing gate among
// G1-G6 / B4E is identified from a single placement.
static BYTE *g_ecadTramp = NULL;
static void ecad_hook_log(DWORD ebxReg, DWORD ebpReg) {
    BYTE *netman = *(BYTE **)0x13DAAD0;
    DWORD gd14 = 0xFFFFFFFF, gd7c = 0xFFFFFFFF, gd78 = 0xFFFFFFFF;
    DWORD a8 = 0, aC = 0, a10 = 0;
    __try {
        if (ebxReg > 0x10000 && ebxReg < 0x7FFF0000) {
            gd14 = *(DWORD *)(ebxReg + 0x14);
            gd7c = *(DWORD *)(ebxReg + 0x7C);
            gd78 = *(DWORD *)(ebxReg + 0x78);
        }
        if (ebpReg > 0x10000 && ebpReg < 0x7FFF0000) {
            a8 = *(DWORD *)(ebpReg + 8);
            aC = *(DWORD *)(ebpReg + 0xC);
            a10 = *(DWORD *)(ebpReg + 0x10);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    int b4c = -1, b4d = -1, b4e = -1, b4f = -1, b60 = -1;
    __try {
        if (netman) {
            b4c = netman[0xB4C]; b4d = netman[0xB4D]; b4e = netman[0xB4E];
            b4f = netman[0xB4F]; b60 = netman[0xB60];
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    logf("ECAD00 entry ebx=%08X GD+14=%d GD+7C=%08X GD+78=%d args8=%08X argsC=%08X args10=%08X NetMan B4C=%d B4D=%d B4E=%d B4F=%d B60=%d",
         ebxReg, (int)gd14, gd7c, (int)gd78, a8, aC, a10, b4c, b4d, b4e, b4f, b60);
}
__declspec(naked) static void ecad_hook() {
    __asm {
        pushad
        push ebp
        push ebx
        call ecad_hook_log
        add esp, 8
        popad
        jmp dword ptr [g_ecadTramp]
    }
}
static void install_ecad_hook() {
    BYTE *p = (BYTE *)0x00ECAD00;
    static const BYTE kOrig[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    if (memcmp(p, kOrig, 6) != 0) {
        logf("ECAD00 hook SKIP bytes %02X %02X %02X %02X %02X %02X", p[0], p[1], p[2], p[3], p[4], p[5]);
        return;
    }
    g_ecadTramp = (BYTE *)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!g_ecadTramp) {
        logf("ECAD00 hook VirtualAlloc FAILED err=%lu", GetLastError());
        return;
    }
    memcpy(g_ecadTramp, p, 6);
    BYTE *back = g_ecadTramp + 6;
    back[0] = 0xE9;
    *(DWORD *)(back + 1) = (DWORD)(p + 6) - (DWORD)(back + 5);
    DWORD oldProt = 0;
    if (!VirtualProtect(p, 6, PAGE_EXECUTE_READWRITE, &oldProt)) {
        logf("ECAD00 hook VirtualProtect FAILED err=%lu", GetLastError());
        return;
    }
    p[0] = 0xE9;
    *(DWORD *)(p + 1) = (DWORD)(void *)ecad_hook - (DWORD)(p + 5);
    p[5] = 0x90;
    DWORD dummy = 0;
    VirtualProtect(p, 6, oldProt, &dummy);
    FlushInstructionCache(GetCurrentProcess(), p, 6);
    logf("ECAD00 hook installed tramp=%p", (void *)g_ecadTramp);
}

// D9F150 entry hook (diagnostic v1.15): placement-path entry log.
static BYTE *g_d9fTramp = NULL;
static void d9f150_hook_log(DWORD ecxReg, DWORD esiReg, DWORD arg0, DWORD arg1) {
    logf("D9F150 entry ecx=%08X esi=%08X arg0=%08X arg1=%08X", ecxReg, esiReg, arg0, arg1);
}
__declspec(naked) static void d9f150_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24 + 8]
        push dword ptr [esp + 0x24 + 4]
        push esi
        push ecx
        call d9f150_hook_log
        add esp, 16
        popad
        jmp dword ptr [g_d9fTramp]
    }
}
static void install_d9f150_hook() {
    BYTE *p = (BYTE *)0x00D9F150;
    // Steal only 5 bytes (push ecx; cmp [esi+4],0) - the following
    // je rel8 must NOT be copied (relative branch would go wrong in
    // the trampoline - that crashed the previous test build).
    static const BYTE kOrig[5] = {0x51, 0x83, 0x7E, 0x04, 0x00};
    if (memcmp(p, kOrig, 5) != 0) {
        logf("D9F150 hook SKIP bytes %02X %02X %02X %02X %02X", p[0], p[1], p[2], p[3], p[4]);
        return;
    }
    g_d9fTramp = (BYTE *)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!g_d9fTramp) {
        logf("D9F150 hook VirtualAlloc FAILED err=%lu", GetLastError());
        return;
    }
    memcpy(g_d9fTramp, p, 5);
    BYTE *back = g_d9fTramp + 5;
    back[0] = 0xE9;
    *(DWORD *)(back + 1) = (DWORD)(p + 5) - (DWORD)(back + 5);
    DWORD oldProt = 0;
    if (!VirtualProtect(p, 5, PAGE_EXECUTE_READWRITE, &oldProt)) {
        logf("D9F150 hook VirtualProtect FAILED err=%lu", GetLastError());
        return;
    }
    p[0] = 0xE9;
    *(DWORD *)(p + 1) = (DWORD)(void *)d9f150_hook - (DWORD)(p + 5);
    DWORD dummy = 0;
    VirtualProtect(p, 5, oldProt, &dummy);
    FlushInstructionCache(GetCurrentProcess(), p, 5);
    logf("D9F150 hook installed tramp=%p", (void *)g_d9fTramp);
}

// D881B0 (SetSosSignPos) entry hook (diagnostic v1.17): log caller
// return address to identify which placement path the game took.
static BYTE *g_sosTramp = NULL;
static void sos_hook_log(DWORD retAddr, DWORD ecxReg) {
    BYTE *netman = *(BYTE **)0x13DAAD0;
    float px = 0, py = 0, pz = 0;
    DWORD mapid = 0;
    __try {
        if (netman) {
            memcpy(&px, netman + 0xA80, 4);
            memcpy(&py, netman + 0xA84, 4);
            memcpy(&pz, netman + 0xA88, 4);
            mapid = *(DWORD *)(netman + 0xAA0);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    logf("D881B0 entry ret=%08X ecx=%08X NetManPos=(%.2f,%.2f,%.2f) map=%08X B4D=%d B4E=%d B4F=%d",
         retAddr, ecxReg, px, py, pz, mapid,
         netman ? netman[0xB4D] : -1, netman ? netman[0xB4E] : -1, netman ? netman[0xB4F] : -1);
}
__declspec(naked) static void sos_hook() {
    __asm {
        pushad
        push ecx
        push dword ptr [esp + 0x24]
        call sos_hook_log
        add esp, 8
        popad
        jmp dword ptr [g_sosTramp]
    }
}
static void install_sos_hook() {
    BYTE *p = (BYTE *)0x00D881B0;
    static const BYTE kOrig[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    if (memcmp(p, kOrig, 6) != 0) {
        logf("D881B0 hook SKIP bytes %02X %02X %02X %02X %02X %02X", p[0], p[1], p[2], p[3], p[4], p[5]);
        return;
    }
    g_sosTramp = (BYTE *)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!g_sosTramp) {
        logf("D881B0 hook VirtualAlloc FAILED err=%lu", GetLastError());
        return;
    }
    memcpy(g_sosTramp, p, 6);
    BYTE *back = g_sosTramp + 6;
    back[0] = 0xE9;
    *(DWORD *)(back + 1) = (DWORD)(p + 6) - (DWORD)(back + 5);
    DWORD oldProt = 0;
    if (!VirtualProtect(p, 6, PAGE_EXECUTE_READWRITE, &oldProt)) {
        logf("D881B0 hook VirtualProtect FAILED err=%lu", GetLastError());
        return;
    }
    p[0] = 0xE9;
    *(DWORD *)(p + 1) = (DWORD)(void *)sos_hook - (DWORD)(p + 5);
    p[5] = 0x90;
    DWORD dummy = 0;
    VirtualProtect(p, 6, oldProt, &dummy);
    FlushInstructionCache(GetCurrentProcess(), p, 6);
    logf("D881B0 hook installed tramp=%p", (void *)g_sosTramp);
}

// Guest rendezvous hooks (diagnostic v1.18): C0FED0 GUID-pair gate
// and C0BEB0 pending-join, to see fabricated values vs real GUIDs.
static BYTE *g_c0feTramp = NULL;
static BYTE *g_c0beTramp = NULL;
static void dump16(const char *label, DWORD ptr) {
    char hex[64];
    hex[0] = 0;
    if (ptr > 0x10000 && ptr < 0x7FFF0000) {
        BYTE buf[16];
        bool ok = false;
        __try {
            memcpy(buf, (const void *)(ULONG_PTR)ptr, 16);
            ok = true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        if (ok) {
            for (int i = 0; i < 16; i++) {
                char tmp[4];
                _snprintf(tmp, sizeof(tmp), "%02X", buf[i]);
                strcat(hex, tmp);
            }
        }
    }
    logf("  %s @%08X = %s", label, ptr, hex);
}
// B2c-128: hex dump helper (up to 240 bytes, 32 bytes/line) for locating embedded XSESSION_INFO blobs.
static void diag_hexdump(const char *tag, DWORD ptr, DWORD len) {
    if (ptr <= 0x10000 || ptr >= 0x7FFF0000) return;
    if (len > 240) len = 240;
    BYTE buf[240];
    __try {
        memcpy(buf, (const void *)(ULONG_PTR)ptr, len);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    for (DWORD off = 0; off < len; off += 32) {
        char line[65];
        DWORD n = len - off;
        if (n > 32) n = 32;
        for (DWORD i = 0; i < n; i++) {
            char t[4];
            _snprintf(t, sizeof(t), "%02X", buf[off + i]);
            line[i * 2] = t[0];
            line[i * 2 + 1] = t[1];
        }
        line[n * 2] = 0;
        logf("%s+%03X %s", tag, (unsigned)off, line);
    }
}
static void c0fed0_log(DWORD ecxReg, DWORD a1, DWORD a2) {
    BYTE *mgrNet = *(BYTE **)0x13E0824;
    DWORD netGuid = mgrNet ? (DWORD)(mgrNet + 0xA00) : 0;
    logf("C0FED0 entry ecx=%08X arg1(stringGUID)=%08X arg2(src)=%08X", ecxReg, a1, a2);
    dump16("NetManGUID", netGuid);
    dump16("stringGUID", a1);
    dump16("src+0x10 pair1", a2 + 0x10);
    dump16("src+0x20 pair2", a2 + 0x20);
    dump16("src+0x30 pair3", a2 + 0x30);
}
__declspec(naked) static void c0fed0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push ecx
        call c0fed0_log
        add esp, 12
        popad
        jmp dword ptr [g_c0feTramp]
    }
}
static volatile LONG g_pendingCount = 0;
static void c0beb0_log(DWORD a1, DWORD a2) {
    InterlockedIncrement(&g_pendingCount);
    if (!g_verboseLog) return;
    logf("C0BEB0 entry session=%08X guidPtr=%08X", a1, a2);
    dump16("pendingGUID", a2);
    DWORD st = 0xFFFFFFFF;
    __try {
        if (a1 > 0x10000 && a1 < 0x7FFF0000) st = *(DWORD *)(a1 + 0x50);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    logf("  session+0x50=%08X", st);
}
__declspec(naked) static void c0beb0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        call c0beb0_log
        add esp, 8
        popad
        jmp dword ptr [g_c0beTramp]
    }
}
static bool install_one_hook(DWORD va, const BYTE *orig, int len, void *hookFn, BYTE **trampOut, const char *name) {
    BYTE *p = (BYTE *)(ULONG_PTR)va;
    if (memcmp(p, orig, len) != 0) {
        logf("%s hook SKIP bytes mismatch at %08X", name, (unsigned)va);
        return false;
    }
    BYTE *tramp = (BYTE *)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!tramp) {
        logf("%s hook VirtualAlloc FAILED err=%lu", name, GetLastError());
        return false;
    }
    memcpy(tramp, p, len);
    BYTE *back = tramp + len;
    back[0] = 0xE9;
    *(DWORD *)(back + 1) = (DWORD)(p + len) - (DWORD)(back + 5);
    DWORD oldProt = 0;
    if (!VirtualProtect(p, len, PAGE_EXECUTE_READWRITE, &oldProt)) {
        logf("%s hook VirtualProtect FAILED err=%lu", name, GetLastError());
        return false;
    }
    p[0] = 0xE9;
    *(DWORD *)(p + 1) = (DWORD)hookFn - (DWORD)(p + 5);
    for (int i = 5; i < len; i++) p[i] = 0x90;
    DWORD dummy = 0;
    VirtualProtect(p, len, oldProt, &dummy);
    FlushInstructionCache(GetCurrentProcess(), p, len);
    *trampOut = tramp;
    logf("%s hook installed tramp=%p", name, (void *)tramp);
    return true;
}
static void install_guest_hooks() {
    static const BYTE kOrigBe[6] = {0x32, 0xC0, 0x83, 0x79, 0x50, 0x00};
    install_one_hook(0x00C0BEB0, kOrigBe, 6, (void *)c0beb0_hook, &g_c0beTramp, "C0BEB0");
    if (g_diagHooks) {
        static const BYTE kOrigFe[7] = {0x6A, 0xFF, 0x68, 0x5F, 0x8D, 0x08, 0x01};
        install_one_hook(0x00C0FED0, kOrigFe, 7, (void *)c0fed0_hook, &g_c0feTramp, "C0FED0");
    }
}

// B1 diagnostics: guest completion/dispatch chain (70FA10 validator,
// C10160 completion callback, C10910 result processing). Helpers __cdecl.
static BYTE *g_d70faTramp = NULL;
static BYTE *g_dc101Tramp = NULL;
static BYTE *g_dc109Tramp = NULL;
static bool diag_rd32(DWORD ptr, DWORD *out) {
    if (ptr <= 0x10000 || ptr >= 0x7FFF0000) return false;
    __try {
        *out = *(DWORD *)(ULONG_PTR)ptr;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
static void diag_desc_bytes(DWORD desc, BYTE *b4, BYTE *b5, BYTE *b6) {
    *b4 = *b5 = *b6 = 0xFF;
    if (desc <= 0x10000 || desc >= 0x7FFF0000) return;
    __try {
        *b4 = *(BYTE *)(ULONG_PTR)(desc + 4);
        *b5 = *(BYTE *)(ULONG_PTR)(desc + 5);
        *b6 = *(BYTE *)(ULONG_PTR)(desc + 6);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}
static void diag70fa_log(DWORD retaddr, DWORD ecxReg, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n > 120 && (n % 200) != 0) return;
    logf("DIAG70FA10 #%d ret=%08X ecx=%08X a1=%08X a2=%08X a3=%08X", n, retaddr, ecxReg, a1, a2, a3);
    if (n <= 120) dump16("DIAG70FA10 a1", a1);
}
__declspec(naked) static void diag70fa_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x30]
        call diag70fa_log
        add esp, 20
        popad
        jmp dword ptr [g_d70faTramp]
    }
}
static void diagc10160_log(DWORD eaxReg, DWORD payload) {
    static int n = 0;
    n++;
    if (n > 120 && (n % 200) != 0) return;
    DWORD type = 0xFFFFFFFF, desc = 0;
    BYTE b4, b5, b6;
    diag_rd32(payload, &type);
    diag_rd32(payload + 0xC8, &desc);
    diag_desc_bytes(desc, &b4, &b5, &b6);
    logf("DIAGC10160 #%d eax(this)=%08X payload=%08X type=%08X desc=%08X b4=%u b5=%u b6=%u",
         n, eaxReg, payload, type, desc, b4, b5, b6);
}
__declspec(naked) static void diagc10160_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diagc10160_log
        add esp, 8
        popad
        jmp dword ptr [g_dc101Tramp]
    }
}
static void diagc10910_log(DWORD ecxReg, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n > 200 && (n % 200) != 0) return;
    DWORD begin = 0, end = 0, desc = 0;
    int bagCount = -1;
    BYTE b4, b5, b6;
    if (diag_rd32(ecxReg + 0x80, &begin) && diag_rd32(ecxReg + 0x84, &end) && end >= begin)
        bagCount = (int)((end - begin) / 0x18);
    diag_rd32(ecxReg + 0xC8, &desc);
    diag_desc_bytes(desc, &b4, &b5, &b6);
    logf("DIAGC10910 #%d payload=%08X a1=%08X a2=%u a3=%u bagCount=%d desc=%08X b4=%u b5=%u b6=%u",
         n, ecxReg, a1, a2, a3, bagCount, desc, b4, b5, b6);
}
__declspec(naked) static void diagc10910_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diagc10910_log
        add esp, 16
        popad
        jmp dword ptr [g_dc109Tramp]
    }
}
static void install_diag_hooks() {
    static const BYTE k70fa[7] = {0x6A, 0xFF, 0x68, 0x40, 0x29, 0x06, 0x01};
    install_one_hook(0x0070FA10, k70fa, 7, (void *)diag70fa_hook, &g_d70faTramp, "DIAG70FA10");
    static const BYTE kc101[5] = {0x55, 0x8B, 0x6C, 0x24, 0x08};
    install_one_hook(0x00C10160, kc101, 5, (void *)diagc10160_hook, &g_dc101Tramp, "DIAGC10160");
    static const BYTE kc109[7] = {0x6A, 0xFF, 0x68, 0x31, 0x11, 0x09, 0x01};
    install_one_hook(0x00C10910, kc109, 7, (void *)diagc10910_hook, &g_dc109Tramp, "DIAGC10910");
}

// B2a QoS-advancement diagnostics: state-0x15 setter 0x73B340, pending scan
// 0xC0FEA0, QoS handler 0x73A080, JoinRemote caller 0x744330. Helpers __cdecl.
static BYTE *g_q73bTramp = NULL;
static BYTE *g_qc0feTramp = NULL;
static BYTE *g_q73aTramp = NULL;
static BYTE *g_q7443Tramp = NULL;
static void qos73b340_log(DWORD ecxReg, DWORD vecPtr) {
    static int n = 0;
    n++;
    if (n > 500 && (n % 100) != 0) return;
    DWORD begin = 0, end = 0, state = 0xFFFFFFFF;
    int count = -1;
    diag_rd32(vecPtr + 4, &begin);
    diag_rd32(vecPtr + 8, &end);
    if (begin && end >= begin) count = (int)((end - begin) / 0x60);
    diag_rd32(ecxReg + 0xA0, &state);
    logf("QOS73B340 #%d this=%08X vec=%08X begin=%08X end=%08X count=%d stateA0pre=%08X",
         n, ecxReg, vecPtr, begin, end, count, (unsigned)state);
    if (count > 0 && n <= 20) dump16("QOS73B340 elem0payload", begin + 0x34);
}
__declspec(naked) static void qos73b340_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call qos73b340_log
        add esp, 8
        popad
        jmp dword ptr [g_q73bTramp]
    }
}
static void qosc0fea0_log(DWORD mgr) {
    static int n = 0;
    n++;
    if (n > 120 && (n % 200) != 0) return;
    DWORD latch = 0, succ = 0, att = 0, e6 = 0, ee = 0, f6 = 0, fe = 0, c150 = 0, c164 = 0;
    DWORD desc = 0, d1d = 0, d58 = 0, listObj = 0, node = 0;
    diag_rd32(mgr + 0x1C, &latch);
    diag_rd32(mgr + 0x1D, &succ);
    diag_rd32(mgr + 0xD0, &att);
    diag_rd32(mgr + 0xE6, &e6);
    diag_rd32(mgr + 0xEE, &ee);
    diag_rd32(mgr + 0xF6, &f6);
    diag_rd32(mgr + 0xFE, &fe);
    diag_rd32(mgr + 0x150, &c150);
    diag_rd32(mgr + 0x164, &c164);
    diag_rd32(mgr + 0x20, &desc);
    if (desc) {
        diag_rd32(desc + 0x1D, &d1d);
        diag_rd32(desc + 0x58, &d58);
    }
    diag_rd32(mgr + 0x160, &listObj);
    if (listObj) diag_rd32(listObj, &node);
    logf("QOSC0FEA0 #%d mgr=%08X latch1C=%02X succ1D=%02X attD0=%d inflight=%02X/%02X/%02X/%02X cnt150=%d cnt164=%d desc=%08X desc1D=%02X desc58=%08X listNode=%08X",
         n, mgr, latch & 0xFF, succ & 0xFF, (int)att, e6 & 0xFF, ee & 0xFF, f6 & 0xFF, fe & 0xFF,
         (int)c150, (int)c164, desc, d1d & 0xFF, (unsigned)d58, node);
    if (n <= 120 && node) dump16("QOSC0FEA0 node+8guid", node + 8);
}
__declspec(naked) static void qosc0fea0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call qosc0fea0_log
        add esp, 4
        popad
        jmp dword ptr [g_qc0feTramp]
    }
}
static volatile LONG g_qosHandlerSeen = 0;
static void qos73a080_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    InterlockedIncrement(&g_qosHandlerSeen);
    if (!g_verboseLog) return;
    if (n > 300 && (n % 100) != 0) return;
    DWORD state = 0xFFFFFFFF, cc = 0xFFFFFFFF, beg = 0, end = 0;
    int count = -1;
    diag_rd32(ecxReg + 0xA0, &state);
    diag_rd32(ecxReg + 0xCC, &cc);
    diag_rd32(ecxReg + 0xC0, &beg);
    diag_rd32(ecxReg + 0xC4, &end);
    if (beg && end >= beg) count = (int)((end - beg) / 0x60);
    logf("QOS73A080 #%d this=%08X stateA0=%08X count=%d handleCC=%08X beg=%08X end=%08X",
         n, ecxReg, (unsigned)state, count, (unsigned)cc, beg, end);
    if (count > 0 && n <= 60) {
        dump16("QOS73A080 elem0+0x34", beg + 0x34);
        dump16("QOS73A080 elem0+0x44", beg + 0x44);
    }
}
__declspec(naked) static void qos73a080_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call qos73a080_log
        add esp, 4
        popad
        jmp dword ptr [g_q73aTramp]
    }
}
static void qos744330_log(DWORD owner) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD o14 = 0, sub = 0, h6c = 0, s20 = 0, o50lo = 0, o50hi = 0;
    diag_rd32(owner + 0x14, &o14);
    sub = o14 ? o14 + 8 : 0;
    diag_rd32(owner + 0x6C, &h6c);
    if (sub) diag_rd32(sub + 0x20, &s20);
    diag_rd32(owner + 0x50, &o50lo);
    diag_rd32(owner + 0x54, &o50hi);
    logf("QOS744330 #%d owner=%08X owner14=%08X sub=%08X handle6C=%08X sub20=%08X owner50=%08X%08X",
         n, owner, o14, sub, (unsigned)h6c, (unsigned)s20, (unsigned)o50hi, (unsigned)o50lo);
    if (sub && n <= 60) {
        dump16("QOS744330 sub+28", sub + 0x28);
        dump16("QOS744330 sub+30", sub + 0x30);
    }
}
__declspec(naked) static void qos744330_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call qos744330_log
        add esp, 4
        popad
        jmp dword ptr [g_q7443Tramp]
    }
}
static void install_qos_hooks() {
    static const BYTE k73a[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8};
    install_one_hook(0x0073A080, k73a, 6, (void *)qos73a080_hook, &g_q73aTramp, "QOS73A080");
    if (g_diagHooks) {
        static const BYTE k73b[6] = {0x51, 0x8B, 0x44, 0x24, 0x08, 0x53};
        install_one_hook(0x0073B340, k73b, 6, (void *)qos73b340_hook, &g_q73bTramp, "QOS73B340");
        static const BYTE kc0fe[6] = {0x53, 0x55, 0x8B, 0x6C, 0x24, 0x0C};
        install_one_hook(0x00C0FEA0, kc0fe, 6, (void *)qosc0fea0_hook, &g_qc0feTramp, "QOSC0FEA0");
        static const BYTE k7443[7] = {0x56, 0x57, 0x8B, 0xF9, 0x8B, 0x47, 0x14};
        install_one_hook(0x00744330, k7443, 7, (void *)qos744330_hook, &g_q7443Tramp, "QOS744330");
    }
}

// B2b diagnostics: transport close-all caller (0xB2B0B0), promotion
// candidate-add (0x5217D0), session-state getter (0x705F90 -> [inner+0x28]).
static BYTE *g_b2b0Tramp = NULL;
static BYTE *g_5217Tramp = NULL;
static BYTE *g_705fTramp = NULL;
static void diagB2B0B0_log(DWORD ecxReg, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 50) return;
    DWORD sock = 0xFFFFFFFF, flags = 0;
    diag_rd32(ecxReg + 0x15C, &sock);
    diag_rd32(ecxReg + 0xB2, &flags);
    logf("DIAGB2B0B0 #%d this=%08X ret=%08X socket=%08X flagsB2=%04X", n, ecxReg, retaddr, (unsigned)sock, flags & 0xFFFF);
}
__declspec(naked) static void diagB2B0B0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diagB2B0B0_log
        add esp, 8
        popad
        jmp dword ptr [g_b2b0Tramp]
    }
}
static void diag5217_log(DWORD ecxReg, DWORD edxReg, DWORD ediReg) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD beg = 0, end = 0, cap = 0, val = 0xFFFFFFFF;
    int count = -1, capn = -1;
    diag_rd32(edxReg + 4, &beg);
    diag_rd32(edxReg + 8, &end);
    diag_rd32(edxReg + 0xC, &cap);
    if (beg && end >= beg) count = (int)((end - beg) / 4);
    if (beg && cap >= beg) capn = (int)((cap - beg) / 4);
    diag_rd32(ediReg, &val);
    logf("DIAG5217D0 #%d ecx=%08X edx(vec)=%08X edi=%08X beg=%08X end=%08X cap=%08X count=%d capn=%d val=%08X",
         n, ecxReg, edxReg, ediReg, beg, end, cap, count, capn, (unsigned)val);
}
__declspec(naked) static void diag5217_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x00]
        push dword ptr [esp + 0x18]
        push dword ptr [esp + 0x20]
        call diag5217_log
        add esp, 12
        popad
        jmp dword ptr [g_5217Tramp]
    }
}
// B2c-121: connectobj watch (set at 732A40 enqueue, polled from diag705F90_log).
static volatile DWORD g_connWatch = 0;
static DWORD g_connWatchStart = 0, g_connWatchLast = 0;
static void diag705F90_log(DWORD ecxReg, DWORD retaddr) {
    if (g_connWatch) {  // B2c-121: periodic connobj state snapshot for 90s post-enqueue
        DWORD c = g_connWatch;
        DWORD now = GetTickCount();
        if (now - g_connWatchStart < 90000 && now - g_connWatchLast >= 500) {
            g_connWatchLast = now;
            DWORD cvt = 0, wmode = 0xFFFFFFFF, wseq = 0xFFFFFFFF, wt0 = 0, wt1 = 0, v20 = 0, v24 = 0, v30 = 0, v34 = 0, v68 = 0, v6c = 0;
            diag_rd32(c, &cvt);
            diag_rd32(c + 0x1C, &wmode);
            diag_rd32(c + 0x18, &wseq);
            diag_rd32(c + 0x10, &wt0);
            diag_rd32(c + 0x14, &wt1);
            diag_rd32(c + 0x20, &v20);
            diag_rd32(c + 0x24, &v24);
            diag_rd32(c + 0x30, &v30);
            diag_rd32(c + 0x34, &v34);
            diag_rd32(c + 0x68, &v68);
            diag_rd32(c + 0x6C, &v6c);
            DWORD gmW = *(DWORD *)0x13DFE4C, f4W = 0, f88W = 0xFFFFFFFF, scntW = 0xFFFFFFFF;  // B2c-124
            if (gmW && diag_rd32(gmW + 8, &f4W) && f4W) { diag_rd32(f4W + 0x88, &f88W); diag_rd32(f4W + 0x18, &scntW); }
            logf("CONNWATCH t=%lums conn=%08X vt=%08X mode=%d seq=%d ts=%08X/%08X f20=%08X/%08X f30=%08X/%08X f68=%08X/%08X f4=%08X f88=%d scnt=%d",
                 (unsigned long)(now - g_connWatchStart), c, cvt, (int)wmode, (int)wseq, wt0, wt1, v20, v24, v30, v34, v68, v6c, f4W, (int)f88W, (int)scntW);
        }
    }

    static int n = 0;
    static int dn = 0;
    static int dist[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    DWORD inner = 0, pred = 0xFFFFFFFF, f4 = 0;
    diag_rd32(ecxReg, &inner);
    if (inner) diag_rd32(inner + 0x28, &pred);
    diag_rd32(ecxReg + 4, &f4);
    // Desc-tick consumer calls from 0xFCDxxx-0xFDExxx; sample those in
    // detail (session = obj-0x24), count the predicted-state distribution.
    if (retaddr >= 0x00FCD000 && retaddr < 0x00FE0000) {
        dn++;
        if (pred < 8) dist[pred]++; else dist[7]++;
        if (dn <= 120) {
            DWORD sess = ecxReg >= 0x24 ? ecxReg - 0x24 : 0;
            DWORD st = 0xFFFFFFFF, f74 = 0xFFFFFFFF, f48 = 0;
            if (sess) {
                diag_rd32(sess + 0x50, &st);
                diag_rd32(sess + 0x74, &f74);
                diag_rd32(sess + 0x48, &f48);
            }
            logf("DIAG705F90-DESC #%d ret=%08X obj=%08X inner=%08X pred=%d sess=%08X sessState50=%08X sess74=%08X sess48=%08X",
                 dn, retaddr, ecxReg, inner, (int)pred, sess, (unsigned)st, (unsigned)f74, (unsigned)f48);
        }
        if ((dn % 5000) == 0)
            logf("DIAG705F90-DESC summary dn=%d dist0=%d 1=%d 2=%d 3=%d 4=%d 5=%d 6=%d other=%d",
                 dn, dist[0], dist[1], dist[2], dist[3], dist[4], dist[5], dist[6], dist[7]);
        return;
    }
    n++;
    if (n > 120 && (n % 200) != 0) return;
    logf("DIAG705F90 #%d obj=%08X field4=%08X inner=%08X predState28=%08X", n, ecxReg, f4, inner, (unsigned)pred);
}
__declspec(naked) static void diag705F90_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag705F90_log
        add esp, 8
        popad
        jmp dword ptr [g_705fTramp]
    }
}
static void install_b2b_hooks() {
    static const BYTE kb2b0[7] = {0x6A, 0xFF, 0x68, 0x98, 0xA3, 0x07, 0x01};
    install_one_hook(0x00B2B0B0, kb2b0, 7, (void *)diagB2B0B0_hook, &g_b2b0Tramp, "DIAGB2B0B0");
    static const BYTE k5217[6] = {0x51, 0x53, 0x56, 0x8B, 0x72, 0x04};
    install_one_hook(0x005217D0, k5217, 6, (void *)diag5217_hook, &g_5217Tramp, "DIAG5217D0");
    static const BYTE k705f[7] = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x00705F90, k705f, 7, (void *)diag705F90_hook, &g_705fTramp, "DIAG705F90");
}

// B2b-2: fake-peer creation replicated from C0D6F0/C126F0/C132C0/C136E0/
// C15400, driven from a C15610-entry hook on the game thread (pre-tick).
// Helpers __cdecl; game calls with custom register conventions run in the
// naked stub with fn pointers in globals (indirect calls only).
static BYTE *g_peerTramp = NULL;
static BYTE *g_c14dTramp = NULL;
static BYTE *g_b299Tramp = NULL;
static BYTE g_fakeGuid[16];
static BYTE g_entryGuid[64];
static BYTE g_zero8buf[8];
static BYTE g_peerTemplate[0x30];
static DWORD g_pFakeGuid = 0, g_pEntryGuid = 0, g_pZero8 = 0, g_pTemplate = 0;
static DWORD g_pMgrB = 0, g_pSosDb = 0, g_pCtx = 0;
static DWORD g_fakeNodeInfo = 0, g_fakeSosPayload = 0, g_fakeEntry = 0;
static volatile LONG g_peerCreated = 0;
static DWORD g_peerTickCount = 0;
// B2c-142: 4-player per-peer runtime state (1 Host + up to 3 White Phantoms)
struct PeerRuntime {
    DWORD fakeNodeInfo;
    DWORD fakeSosPayload;
    DWORD fakeEntry;
    DWORD bcastPayload;
    DWORD connectEntry;
    DWORD connectIdx;
    LONG  connectDone;
    LONG  created;
    LONG  bcastRegDone;
    LONG  injectSeen;
    LONG  appliedGen;
    DWORD tickCount;
    DWORD lastSentPkt;
    IN_ADDR connectedIp;
    WORD    connectedPort;
    BYTE    fakeGuid[16];
    BYTE    peerSockaddr[16];
    // Sign send tracking per peer
    DWORD lastSentPair0;
    DWORD lastSentPair1;
    DWORD signAge;
    int   signSends;
    LONG  signGen;
};
static PeerRuntime g_rt[MAX_PEERS];
static int g_activePeerIdx = 0;
static volatile LONG g_rrPeerCursor = 0;

struct SignTrack {
    bool  used;
    DWORD pair0;
    DWORD pair1;
    DWORD entry;
    DWORD copyObj;
    DWORD copyMgr;
    bool  regDone;
    bool  summonDone;
    DWORD lastSeenTick;
};
static SignTrack g_signs[8];
static DWORD g_lastSummonCallTick = 0;
// B2c-144: persistent dedupe ring preventing zombie re-summon across XSessionDelete resets
static DWORD g_summonedPairs[16][2];
static int   g_summonedPairsN = 0;
static bool sign_pair_already_summoned(DWORD p0, DWORD p1) {
    for (int i = 0; i < 16; i++) {
        if (g_summonedPairs[i][0] == p0 && g_summonedPairs[i][1] == p1 && (p0 != 0 || p1 != 0)) return true;
    }
    return false;
}
static void sign_pair_mark_summoned(DWORD p0, DWORD p1) {
    if (sign_pair_already_summoned(p0, p1)) return;
    int idx = g_summonedPairsN++ & 15;
    g_summonedPairs[idx][0] = p0;
    g_summonedPairs[idx][1] = p1;
}

static void rt_init_defaults() {
    static bool s_inited = false;
    if (s_inited) return;
    s_inited = true;
    memset(g_rt, 0, sizeof(g_rt));
    memset(g_signs, 0, sizeof(g_signs));
    for (int i = 0; i < MAX_PEERS; i++) {
        g_rt[i].connectIdx = 0xFFFFFFFF;
        g_rt[i].lastSentPair0 = 0xFFFFFFFF;
        g_rt[i].lastSentPair1 = 0xFFFFFFFF;
        g_rt[i].signGen = -1;
    }
}
static int __cdecl is_managed_connect_entry(DWORD entry) {
    if (!entry) return 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (g_rt[i].connectEntry == entry) return 1;
    }
    return 0;
}
static int sign_track_find_or_alloc(DWORD p0, DWORD p1) {
    for (int i = 0; i < 8; i++) {
        if (g_signs[i].used && g_signs[i].pair0 == p0 && g_signs[i].pair1 == p1) return i;
    }
    for (int i = 0; i < 8; i++) {
        if (!g_signs[i].used) {
            memset(&g_signs[i], 0, sizeof(SignTrack));
            g_signs[i].used = true;
            g_signs[i].pair0 = p0;
            g_signs[i].pair1 = p1;
            g_signs[i].lastSeenTick = GetTickCount();
            return i;
        }
    }
    DWORD oldestAge = 0; int oldIdx = 0; DWORD now = GetTickCount();
    for (int i = 0; i < 8; i++) {
        DWORD age = now - g_signs[i].lastSeenTick;
        if (age > oldestAge) { oldestAge = age; oldIdx = i; }
    }
    memset(&g_signs[oldIdx], 0, sizeof(SignTrack));
    g_signs[oldIdx].used = true;
    g_signs[oldIdx].pair0 = p0;
    g_signs[oldIdx].pair1 = p1;
    g_signs[oldIdx].lastSeenTick = now;
    return oldIdx;
}
static int rt_find_peer_by_ip(IN_ADDR ip) {
    if (ip.s_addr == 0) return -1;
    PeerTableSnapshot ts;
    peer_get_table_snapshot(&ts);
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!ts.peers[i].active) continue;
        if (ts.peers[i].virtualIna.s_addr == ip.s_addr ||
            ts.peers[i].ip.s_addr == ip.s_addr ||
            (ts.peers[i].wanLanIp.s_addr && ts.peers[i].wanLanIp.s_addr == ip.s_addr))
            return i;
    }
    return -1;
}
static DWORD g_tport6004 = 0, g_tport10011 = 0;
static volatile LONG g_connectDone = 0;
static volatile LONG g_injectSeen = 0;  // B2c-19: set after first successful SosDb injection
static DWORD g_peerPosX = 0, g_peerPosY = 0, g_peerPosZ = 0;  // B2c-20: real peer pos from injected entry
static DWORD g_capPair0 = 0xFFFFFFFF, g_capPair1 = 0xFFFFFFFF;  // B2c-29: captured real sign pair
static DWORD g_capEntry = 0;  // B2c-135: live placed sign entry for direct C14DF0 type0 send
static volatile LONG g_sessionGen = 0;  // B2c-135: incremented on XSessionDelete to reset caches
static DWORD g_capPosX = 0, g_capPosY = 0, g_capPosZ = 0, g_capAng = 0;  // B2c-73: captured sign pos bits (entry+0x24/28/2C/30)
static DWORD g_lastSentPair0 = 0xFFFFFFFF, g_lastSentPair1 = 0xFFFFFFFF;
static DWORD g_lastRegPair0 = 0xFFFFFFFF, g_lastRegPair1 = 0xFFFFFFFF;  // B2c-39: register-once dedupe
static BYTE g_capBlob28[28];
static DWORD g_capEntryStruct[16];
static volatile LONG g_signPending = 0;
static DWORD g_blobObj[4];
static DWORD g_pairBuf[2];
static DWORD g_ackEntry = 0, g_ackPair0 = 0xFFFFFFFF, g_ackPair1 = 0xFFFFFFFF;  // B2c-33: acked entry for snapshot seeding
static volatile LONG g_ackPending = 0;
static DWORD g_signCopyObj = 0, g_signCopyMgr = 0;  // B2c-45: captured in DIAGDDA650 (type0, flag23==1)
static DWORD g_summonPair0 = 0xFFFFFFFF, g_summonPair1 = 0xFFFFFFFF;  // B2c-45: DDC1E0 called once per pair
static volatile LONG g_peerPosValid = 0;
static DWORD g_connectIdx = 0xFFFFFFFF, g_connectIpBE = 0, g_connectPortNet = 0;
static DWORD g_connectEntry = 0;
static BYTE g_peerSockaddr[16];
static DWORD g_pPeerSockaddr = 0;
static DWORD g_drainBuf = 0, g_drainLen = 0, g_drainPkt = 0, g_drainResult = 0;
static DWORD g_lastSentPkt = 0, g_drainTick = 0;
static DWORD g_drainType = 0, g_drainNode = 0, g_drainSentinel = 0;  // B2c-25
static BYTE g_wireBuf[0x1008];  // B2c-25: {'X', type, len16} + payload
static BYTE g_id8[8];           // B2c-25: per-peer id pair for fake entry template
static DWORD g_pId8 = 0;
static DWORD g_bcastPayload = 0;  // B2c-29: NodeInfo idx12 sub-object for broadcast list
static volatile LONG g_bcastRegDone = 0;
static BYTE g_vec60elem[0x60];
static DWORD g_vec60struct[4];
static DWORD g_pVec60 = 0, g_facadeThis = 0, g_facadeResult = 0;
static volatile LONG g_facadeTried = 0;
static BYTE g_joinDesc[0x80];
static DWORD g_joinInner = 0, g_joinArg1Holder = 0, g_pJoinArg1 = 0;
static DWORD g_mgrSingleton = 0, g_joinResult = 0;
static volatile LONG g_joinTried = 1;  // B2c-4 crash: wrong manager identity for 72A410; disabled pending session-manager trace
static DWORD g_fnJoinMethod = 0x72A410;
static DWORD g_Oval = 0, g_Pval = 0, g_joinA0v = 0, g_joinA4v = 0, g_joinByte = 1;
static DWORD g_beforeCount = 0, g_factoryResult = 0;
static volatile LONG g_factoryTried = 0;
static DWORD g_fnFactory = 0x7447D0;
static int peer_drain_pending_from(DWORD payload) {
    // B2c-25: send front packet WITH type header; peer_drain_after pops it on
    // success (send-all over successive ticks instead of resending front forever).
    // B2c-52: walk up to 16 nodes, preferring a genuine type1 len>44 packet (summon
    // blob can sit behind an invalid/stale front in an orphaned pre-recreation payload).
    if (!payload) return 0;
    DWORD sentinel = 0, front = 0, pkt = 0, buf = 0, lenw = 0, typeb = 0, quota = 0;
    if (!diag_rd32(payload + 0x20, &sentinel) || !sentinel) return 0;
    if (!diag_rd32(sentinel, &front) || !front || front == sentinel) return 0;
    DWORD chosen = 0, chosenPkt = 0, chosenBuf = 0, chosenLen = 0, chosenType = 0;
    DWORD node = front;
    for (int pass = 0; pass < 2 && !chosen; pass++) {
        node = front;
        for (int i = 0; i < 16 && node && node != sentinel; i++) {
            DWORD npkt = 0, nbuf = 0, nlen = 0, ntype = 0, nxt = 0;
            diag_rd32(node, &nxt);
            if (diag_rd32(node + 8, &npkt) && npkt && diag_rd32(npkt + 8, &nbuf) && nbuf && diag_rd32(npkt + 6, &nlen)) {
                nlen &= 0xFFFF;
                diag_rd32(npkt + 4, &ntype);
                ntype &= 0xFF;
                if (nlen && nlen <= 0x1000 && ntype <= 2) {
                    if (pass == 0) {
                        if (ntype == 1 && nlen > 44) { chosen = node; chosenPkt = npkt; chosenBuf = nbuf; chosenLen = nlen; chosenType = ntype; break; }
                    } else if (!chosen) {
                        chosen = node; chosenPkt = npkt; chosenBuf = nbuf; chosenLen = nlen; chosenType = ntype;
                    }
                }
            }
            node = nxt;
        }
    }
    if (!chosen) {  // B2c-56: why was a genuine packet skipped? (front fields dump, capped)
        static volatile LONG rejlog = 0;
        DWORD fpkt = 0, fbuf = 0, flen = 0, ftype = 0;
        if (diag_rd32(front + 8, &fpkt) && fpkt) {
            diag_rd32(fpkt + 8, &fbuf);
            diag_rd32(fpkt + 6, &flen);
            diag_rd32(fpkt + 4, &ftype);
        }
        if ((flen & 0xFFFF) > 44 && InterlockedIncrement(&rejlog) <= 20)
            logf("DRAIN-REJ payload=%08X sentinel=%08X front=%08X fpkt=%08X fbuf=%08X flen=%08X ftype=%02X", payload, sentinel, front, fpkt, fbuf, flen & 0xFFFF, ftype & 0xFF);
        return 0;
    }
    front = chosen;
    pkt = chosenPkt;
    buf = chosenBuf;
    lenw = chosenLen;
    typeb = chosenType;
    diag_rd32(payload + 0x44, &quota);
    __try {
        memcpy(g_wireBuf + 4, (void *)(ULONG_PTR)buf, lenw);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
    g_wireBuf[0] = 'X';
    g_wireBuf[1] = (BYTE)typeb;
    g_wireBuf[2] = (BYTE)(lenw & 0xFF);
    g_wireBuf[3] = (BYTE)((lenw >> 8) & 0xFF);
    g_drainBuf = (DWORD)g_wireBuf;
    g_drainLen = lenw + 4;
    g_drainPkt = pkt;
    g_drainType = typeb;
    g_drainNode = front;
    g_drainSentinel = sentinel;
    {
        static volatile LONG dnlog = 0;
        LONG c = InterlockedIncrement(&dnlog);
        if (typeb != 0 || c <= 25)
            logf("DRAIN-PREP type=%d len=%d pkt=%08X buf=%08X quota44=%d payload=%08X", (int)typeb, (int)lenw, pkt, buf, (int)quota, payload);
    }
    return 1;
}
static int peer_drain_pending_for(int idx) {
    PeerRuntime &rt = g_rt[idx];
    if (peer_drain_pending_from(rt.fakeSosPayload)) return 1;
    if (rt.bcastPayload && rt.bcastPayload != rt.fakeSosPayload && peer_drain_pending_from(rt.bcastPayload)) return 1;
    return 0;
}
static int peer_drain_pending() {  // B2c-29/48/142: drain active peer payload + db+0x10 fallback
    if (peer_drain_pending_for(g_activePeerIdx)) return 1;
    if (g_pSosDb) {
        DWORD sent = 0, first = 0;
        if (diag_rd32(g_pSosDb + 0x10, &sent) && sent && diag_rd32(sent, &first)) {
            DWORD node = first;
            for (int i = 0; i < 16 && node && node != sent; i++) {
                DWORD rec = 0, nxt = 0;
                diag_rd32(node + 8, &rec);
                diag_rd32(node, &nxt);
                bool owned = false;
                for (int j = 0; j < MAX_PEERS; j++) {
                    if (rec && (rec == g_rt[j].fakeSosPayload || rec == g_rt[j].bcastPayload)) { owned = true; break; }
                }
                if (rec && !owned && peer_drain_pending_from(rec)) return 1;
                node = nxt;
            }
        }
    }
    return 0;
}
static DWORD g_fnAlloc = 0x560E10;
static DWORD g_fnNodeInfo = 0xC126F0;
static DWORD g_fnInsert = 0xC132C0;
static DWORD g_fnEntry = 0xC136E0;
static DWORD g_fnInsertEntry = 0xC15400;
static BYTE g_sessionInfoBuf[0x3C];
static void fill_xnaddr_ex(XNADDR *out, IN_ADDR ip, WORD port, ULONGLONG xuid);
static void fill_xnaddr_peer(XNADDR *out);
static DWORD g_fakeLockCtl[8];
__declspec(naked) static void fake_lock_stub() {
    __asm {
        mov eax, 1
        ret
    }
}
__declspec(naked) static void fake_unlock_stub() {
    __asm {
        mov eax, 1
        ret
    }
}
static DWORD peer_validate_O(DWORD o) {
    DWORD P = o + 0x180, ov = 0, pv2 = 0, h6c = 0, sent = 0, s4 = 0;
    if (!diag_rd32(o, &ov) || ov != 0x112870C) return 0;
    if (!diag_rd32(P, &pv2) || pv2 != 0x1129208) return 0;
    if (!diag_rd32(P + 0x6C, &h6c) || !h6c) return 0;
    if (!diag_rd32(P + 0x14, &sent) || !sent || !diag_rd32(sent + 4, &s4) || !s4) return 0;
    DWORD A0 = (DWORD)g_nonce, A4 = (DWORD)(g_nonce >> 32);
    DWORD mb = 0, me = 0;
    int dup = 0;
    if (diag_rd32(o + 0x5C, &mb) && diag_rd32(o + 0x60, &me) && mb && me >= mb) {
        for (DWORD m = mb; m < me && (m - mb) < 0x4000; m += 4) {
            DWORD mp = 0, ma0 = 0, ma4 = 0;
            if (!diag_rd32(m, &mp) || !mp) continue;
            if (diag_rd32(mp + 0xA0, &ma0) && diag_rd32(mp + 0xA4, &ma4) && ma0 == A0 && ma4 == A4) dup++;
        }
    }
    if (dup > 1) { logf("JOINFIND duplicate guard dup=%d skip", dup); return 0; }
    g_Oval = o;
    g_Pval = P;
    g_joinA0v = A0;
    g_joinA4v = A4;
    g_joinByte = 1;
    DWORD bc = 0;
    diag_rd32(P + 0x18, &bc);
    g_beforeCount = bc;
    logf("JOINFIND O=%08X P=%08X handle6C=%08X sentinel=%08X beforeCount18=%d dup=%d", o, P, (unsigned)h6c, (unsigned)sent, (int)bc, dup);
    return o;
}
static DWORD peer_find_O() {
    DWORD sm = *(DWORD *)0x13C4D14;
    if (!sm) return 0;
    DWORD v = 0;
    if (!diag_rd32(sm, &v) || v != 0x1127B48) { logf("JOINFIND SM vptr mismatch sm=%08X v=%08X", sm, (unsigned)v); return 0; }
    DWORD p2p = 0;
    if (diag_rd32(sm + 0x7C, &p2p) && p2p) {
        DWORD pv = 0;
        if (diag_rd32(p2p, &pv) && pv == 0x1128C64) {
            DWORD o = 0;
            if (diag_rd32(p2p + 0xA4, &o) && o && peer_validate_O(o)) return o;
            logf("JOINFIND P2P O invalid p2p=%08X o=%08X", p2p, (unsigned)o);
        } else {
            logf("JOINFIND P2P vptr mismatch p2p=%08X v=%08X", p2p, (unsigned)pv);
        }
    }
    // Heap-scan fallback (once): signature *obj==112870C, +0x50==11286FC, +0x180 vptr.
    static int scanDone = 0;
    if (scanDone) return 0;
    scanDone = 1;
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *addr = NULL;
    while (VirtualQuery(addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        BYTE *base = (BYTE *)mbi.BaseAddress;
        SIZE_T regSize = mbi.RegionSize;
        addr = base + regSize;
        if (mbi.State != MEM_COMMIT) continue;
        if (!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY))) continue;
        __try {
            for (SIZE_T i = 0; i + 4 <= regSize; i += 4) {
                DWORD cand = *(DWORD *)(base + i);
                if (cand != 0x112870C) continue;
                DWORD o = (DWORD)(base + i);
                DWORD sec = 0, pv2 = 0, h6c = 0;
                if (diag_rd32(o + 0x50, &sec) && sec == 0x11286FC && diag_rd32(o + 0x180, &pv2) && pv2 == 0x1129208 && diag_rd32(o + 0x180 + 0x6C, &h6c) && h6c) {
                    logf("JOINFIND heap-scan hit O=%08X", o);
                    if (peer_validate_O(o)) return o;
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        if ((DWORD_PTR)addr >= 0x7FFF0000) break;
    }
    logf("JOINFIND heap-scan found none");
    return 0;
}
// B2c-16: transport queue-size fields (+0xB4 descA, +0xB8 descB, +0xAC bufsize)
// are zero in the stub model because real socket-init (0xB2A0C0) early-returns
// when a socket already exists. descA/descB queues then get capacity 1 and
// corrupt memory on the first delivered packet. Poke 0x4000/0x4000 and call the
// game's own buffer-setter 0xB2A260(t, 0x4D0) (allocates +0x9C, sets +0xAC).
static void peer_fix_transport(DWORD t) {
    DWORD b4 = 0, b8 = 0, ac = 0, p9c = 0, sock = 0, wrap = 0, wrapVt = 0, dA0 = 0, dA4 = 0;
    diag_rd32(t + 0xB4, &b4);
    diag_rd32(t + 0xB8, &b8);
    diag_rd32(t + 0xAC, &ac);
    diag_rd32(t + 0x9C, &p9c);
    diag_rd32(t + 0x15C, &sock);
    diag_rd32(t + 0xBC, &wrap);
    diag_rd32(t + 0xA0, &dA0);
    diag_rd32(t + 0xA4, &dA4);
    if (wrap) diag_rd32(wrap, &wrapVt);
    logf("TRANSPORT-FIX tport=%08X pre B4=%X B8=%X AC=%X 9C=%08X sock15C=%08X wrapBC=%08X wrapVt=%08X delA0=%08X delA4=%08X",
         t, (unsigned)b4, (unsigned)b8, (unsigned)ac, p9c, sock, wrap, wrapVt, dA0, dA4);
    __try {
        if (!b4) *(DWORD *)(ULONG_PTR)(t + 0xB4) = 0x4000;
        if (!b8) *(DWORD *)(ULONG_PTR)(t + 0xB8) = 0x4000;
        if (!ac) {
            typedef BYTE(__thiscall *pfnBufSet)(DWORD, DWORD);
            BYTE ok = ((pfnBufSet)0x00B2A260)(t, 0x4D0);
            logf("TRANSPORT-FIX B2A260(0x4D0) result=%u", (unsigned)ok);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        logf("TRANSPORT-FIX exception");
    }
    diag_rd32(t + 0xB4, &b4);
    diag_rd32(t + 0xB8, &b8);
    diag_rd32(t + 0xAC, &ac);
    diag_rd32(t + 0x9C, &p9c);
    logf("TRANSPORT-FIX post B4=%X B8=%X AC=%X 9C=%08X", (unsigned)b4, (unsigned)b8, (unsigned)ac, p9c);
}
// B2c-29: real-builder calls on the tick thread. C132C0(cont,bcast) ret4,
// C14C70(payload,entry,blobObj) ret 0xC, C14950(payload edi; pair,mode) ret8.
__declspec(naked) static DWORD bcast_register_call(DWORD cont, DWORD bcast) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x14]
        push dword ptr [esp + 0x18]
        mov eax, 0x00C132C0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
__declspec(naked) static DWORD sign_targeted_call(DWORD payload, DWORD entry, DWORD blobobj) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        push dword ptr [esp + 0x1C]
        push dword ptr [esp + 0x1C]
        push dword ptr [esp + 0x1C]
        mov eax, 0x00C14C70
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
__declspec(naked) static DWORD sign_ack_call(DWORD payload, DWORD pairbuf) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov edi, dword ptr [esp + 0x14]
        push 0
        push dword ptr [esp + 0x1C]
        mov eax, 0x00C14950
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
static bool sos_entry_is_live(DWORD entry, DWORD expectPair0, DWORD expectPair1);  // fwd, defined below (B2c-133/135)
// B2c-135: direct type=0 len=124 broadcast via C14DF0 (edi=payload, push entry; ret 4 verified).
__declspec(naked) static DWORD sign_broadcast0_call(DWORD payload, DWORD entry) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov edi, dword ptr [esp + 0x14]
        push dword ptr [esp + 0x18]
        mov eax, 0x00C14DF0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
static void peer_sign_send_check() {  // B2c-29/31/135/142: broadcast captured placement to all active peers
    if (g_capPair0 == 0xFFFFFFFF) return;
    bool anyPending = (InterlockedExchange(&g_signPending, 0) != 0);
    for (int i = 0; i < MAX_PEERS; i++) {
        PeerRuntime &rt = g_rt[i];
        if (!rt.fakeSosPayload || !rt.created) continue;
        if (rt.signGen != g_sessionGen) { rt.signSends = 0; rt.signAge = 0; rt.signGen = g_sessionGen; }
        int newPair = (g_capPair0 != rt.lastSentPair0 || g_capPair1 != rt.lastSentPair1);
        if (newPair) { rt.signSends = 0; rt.signAge = 0; }
        rt.signAge++;
        int want = newPair || anyPending || (rt.signAge >= 90 && rt.signSends > 0 && rt.signSends < 3);
        if (!want) continue;
        DWORD r0 = 0;
        if (g_capEntry && sos_entry_is_live(g_capEntry, g_capPair0, g_capPair1)) {
            DWORD b89 = 0;
            if (diag_rd32(g_capEntry + 0x89, &b89) && (b89 & 0xFF) == 0) {
                __try { *(BYTE *)(ULONG_PTR)(g_capEntry + 0x89) = 1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }
            r0 = sign_broadcast0_call(rt.fakeSosPayload, g_capEntry);
        }
        g_blobObj[0] = 0;
        g_blobObj[1] = 0;
        g_blobObj[2] = 28;
        g_blobObj[3] = (DWORD)g_capBlob28;
        g_pairBuf[0] = g_capPair0;
        g_pairBuf[1] = g_capPair1;
        DWORD r1 = sign_targeted_call(rt.fakeSosPayload, (DWORD)g_capEntryStruct, (DWORD)g_blobObj);
        DWORD r2 = sign_ack_call(rt.fakeSosPayload, (DWORD)g_pairBuf);
        rt.lastSentPair0 = g_capPair0;
        rt.lastSentPair1 = g_capPair1;
        rt.signSends++;
        rt.signAge = 0;
        logf("SIGN-SEND peer[%d] #%d pair=%08X/%08X bcast0Ret=%08X targetedRet=%08X ackRet=%08X payload=%08X (B2c-142)",
             i, rt.signSends, g_capPair0, g_capPair1, r0, r1, r2, rt.fakeSosPayload);
    }
}
// B2c-33: seed db70 snapshot for acked entry (replicates C15610 phase-5 creation C15A06..C15B23),
// run on SosDb tick thread AFTER original tick via peer_tick_hook trampoline call.
__declspec(naked) static void sign_name_copy(DWORD dst, DWORD src) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x14]
        mov edx, dword ptr [esp + 0x18]
        mov eax, 0x00515EF0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-137: snapshot94 ctor 0x004854A0 takes obj in ESI (NOT ECX! plain ret at 0x00485517 verified).
__declspec(naked) static void sign_obj_ctor_call(DWORD obj) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov esi, dword ptr [esp + 0x14]
        mov eax, 0x004854A0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-39: register snapshot94 via real DDC340 (edi=mgrReq, push obj; tail-jumps logger ret4).
__declspec(naked) static DWORD sign_register_call(DWORD mgrReq, DWORD obj) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov edi, dword ptr [esp + 0x14]
        push dword ptr [esp + 0x18]
        mov eax, 0x00DDC340
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-45: natural viewer summon request DDC1E0(esi=copyObj, stack mgrReq), ret 4 (verified).
__declspec(naked) static void summon_ddc1e0_call(DWORD copyObj, DWORD mgrReq) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov esi, dword ptr [esp + 0x14]
        push dword ptr [esp + 0x18]
        mov eax, 0x00DDC1E0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-59: viewer session accept 703B80(ecx=holder, arg1, arg2), ret 8 (verified).
__declspec(naked) static DWORD sess_accept_call(DWORD holder, DWORD a1, DWORD a2) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x14]
        push dword ptr [esp + 0x1C]
        push dword ptr [esp + 0x1C]
        mov eax, 0x00703B80
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-119: natural viewer accept D551F0(gamemgr), ret 4 (arg1=gamemgr verified; sole 703B80 caller).
__declspec(naked) static DWORD d551f0_call(DWORD gmgr) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        push dword ptr [esp + 0x14]
        mov eax, 0x00D551F0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-40: direct spawn call DDA650(ecx=copyObj, edx=mgrReq), plain ret.
__declspec(naked) static void sign_spawn_call(DWORD copyObj, DWORD mgrReq) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x14]
        mov edx, dword ptr [esp + 0x18]
        mov eax, 0x00DDA650
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-133: validate cached SosEntry pointer is still live (vtable + pair + db24 list) to prevent UAF writes.
static bool sos_entry_is_live(DWORD entry, DWORD expectPair0, DWORD expectPair1) {
    if (entry <= 0x10000 || entry >= 0x7FFF0000 || !g_pSosDb) return false;
    DWORD vt = 0, p0 = 0, p1 = 0;
    if (!diag_rd32(entry, &vt) || vt != 0x0122CBFC) return false;
    if (!diag_rd32(entry + 0x18, &p0) || !diag_rd32(entry + 0x1C, &p1)) return false;
    if (p0 != expectPair0 || p1 != expectPair1) return false;
    DWORD sentNode = 0, node = 0;
    if (!diag_rd32(g_pSosDb + 0x24, &sentNode) || !sentNode || !diag_rd32(sentNode, &node)) return false;
    for (int i = 0; i < 128 && node && node != sentNode; i++) {
        DWORD en = 0, nxt = 0;
        diag_rd32(node + 8, &en);
        if (en == entry) return true;
        if (!diag_rd32(node, &nxt)) break;
        node = nxt;
    }
    return false;
}
// B2c-135: register a verified type0 sign snapshot once per pair (shared by existing-wrap and fallback-seed paths).
static void register_sign_obj(DWORD entry, DWORD wrap, DWORD obj) {
    if (sign_pair_already_summoned(g_ackPair0, g_ackPair1)) {
        static DWORD s_skipP0 = 0xFFFFFFFF, s_skipP1 = 0xFFFFFFFF;
        if (s_skipP0 != g_ackPair0 || s_skipP1 != g_ackPair1) {
            s_skipP0 = g_ackPair0; s_skipP1 = g_ackPair1;
            logf("SIGN-REGISTER skip already-summoned pair=%08X/%08X (B2c-144)", g_ackPair0, g_ackPair1);
        }
        return;
    }
    int si = sign_track_find_or_alloc(g_ackPair0, g_ackPair1);
    if (g_signs[si].regDone) return;
    DWORD netmgr = 0, mgrReq = 0, objTy = 0xFF;
    if (obj) diag_rd32(obj + 0x22, &objTy);
    diag_rd32(0x13DFDB0, &netmgr);
    if (netmgr) diag_rd32(netmgr + 0x10, &mgrReq);
    if (obj && mgrReq && (objTy & 0xFF) == 0) {
        g_signs[si].regDone = true;
        g_signs[si].entry = entry;
        g_signs[si].copyObj = 0;
        g_signs[si].copyMgr = 0;
        g_lastRegPair0 = g_ackPair0;
        g_lastRegPair1 = g_ackPair1;
        g_signCopyObj = 0;
        g_signCopyMgr = 0;
        DWORD w1e = 0;
        diag_rd32(obj + 0x1C, &w1e);
        if (((w1e >> 16) & 0xFFFF) == 3) {
            __try { *(WORD *)(ULONG_PTR)(obj + 0x1E) = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            logf("SIGN-FIX obj=%08X +0x1E was 3 -> 0 (actorId 0x64)", obj);
        }
        if (g_verboseLog) arm_actor_bp();
        DWORD r = sign_register_call(mgrReq, obj);
        logf("SIGN-REGISTER slot=%d entry=%08X wrap=%08X obj=%08X mgrReq=%08X ret=%08X (B2c-142)", si, entry, wrap, obj, mgrReq, r);
        __try { *(BYTE *)(ULONG_PTR)(entry + 0x8B) = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        logf("SIGN-CLR8B entry=%08X cleared after register", entry);
    } else if (obj && (objTy & 0xFF) != 0) {
        logf("SIGN-REGISTER skip non-type0 obj=%08X type22=%u (B2c-142)", obj, (unsigned)(objTy & 0xFF));
    } else {
        logf("SIGN-REGISTER skipped obj=%08X mgrReq=%08X netmgr=%08X", obj, mgrReq, netmgr);
    }
}
static void peer_sign_seed_check() {
    if (!g_ackPending || !g_pSosDb || !g_ackEntry) return;
    DWORD entry = g_ackEntry;
    DWORD sentNode = 0, first = 0;
    int found = 0;
    DWORD fallbackEn = 0;
    if (!diag_rd32(g_pSosDb + 0x24, &sentNode) || !sentNode || !diag_rd32(sentNode, &first)) return;
    {
        DWORD node = first;
        for (int i = 0; i < 64 && node && node != sentNode; i++) {
            DWORD en = 0, nxt = 0, vt = 0, t4 = 0xFF, p0 = 0, p1 = 0;
            diag_rd32(node + 8, &en);
            if (en && diag_rd32(en, &vt) && vt == 0x0122CBFC && diag_rd32(en + 4, &t4) && t4 == 0) {
                if (en == entry) { found = 1; break; }
                if (!fallbackEn && diag_rd32(en + 0x18, &p0) && diag_rd32(en + 0x1C, &p1) &&
                    p0 == g_ackPair0 && p1 == g_ackPair1) {
                    fallbackEn = en;
                }
            }
            diag_rd32(node, &nxt);
            node = nxt;
        }
    }
    if (!found && fallbackEn) {
        logf("SIGN-SEED fallback adopted live entry=%08X (was %08X) pair=%08X/%08X (B2c-135)", fallbackEn, entry, g_ackPair0, g_ackPair1);
        entry = fallbackEn;
        g_ackEntry = entry;
        found = 1;
    }
    if (!found) {
        static volatile LONG sl = 0;
        if (InterlockedIncrement(&sl) <= 5) logf("SIGN-SEED entry=%08X not in db24, drop pending", entry);
        g_ackEntry = 0;
        InterlockedExchange(&g_ackPending, 0);
        return;
    }
    DWORD sent70 = 0, first70 = 0;
    if (diag_rd32(g_pSosDb + 0x70, &sent70) && sent70 && diag_rd32(sent70, &first70)) {
        DWORD n2 = first70;
        for (int i = 0; i < 64 && n2 && n2 != sent70; i++) {
            DWORD w = 0, w0 = 0, nx = 0;
            diag_rd32(n2 + 8, &w);
            diag_rd32(n2, &nx);
            if (w) diag_rd32(w, &w0);
            if (w0 == entry) {
                static volatile LONG ewlog = 0;
                if (InterlockedIncrement(&ewlog) <= 5) logf("SIGN-SEED already exists entry=%08X wrap=%08X", entry, w);
                DWORD obj = 0;
                diag_rd32(w + 4, &obj);
                register_sign_obj(entry, w, obj);
                InterlockedExchange(&g_ackPending, 0);
                return;
            }
            n2 = nx;
        }
    } else {
        return;
    }
    static DWORD absentEntry = 0, absentPair0 = 0xFFFFFFFF, absentPair1 = 0xFFFFFFFF;
    static LONG absentGen = -1;
    static int absentTicks = 0;
    if (absentEntry != entry || absentPair0 != g_ackPair0 || absentPair1 != g_ackPair1 || absentGen != g_sessionGen) {
        absentEntry = entry; absentPair0 = g_ackPair0; absentPair1 = g_ackPair1; absentGen = g_sessionGen; absentTicks = 0;
    }
    if (++absentTicks <= 5) return;  // B2c-135: short grace window for natural phase-5 snapshot creation
    DWORD ttl = 0;
    diag_rd32(entry + 0x84, &ttl);
    if ((int)ttl < 0x40C00000) {  // < 6.0f (positive-float bit ordering)
        static volatile LONG tl2 = 0;
        if (InterlockedIncrement(&tl2) <= 5) logf("SIGN-SEED entry=%08X ttlBits=%08X too low, wait", entry, ttl);
        return;
    }
    __try {
        if (!*(BYTE *)(ULONG_PTR)(entry + 0x89)) *(BYTE *)(ULONG_PTR)(entry + 0x89) = 1;
        if (!*(BYTE *)(ULONG_PTR)(entry + 0x8A)) *(BYTE *)(ULONG_PTR)(entry + 0x8A) = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    DWORD ctx = *(DWORD *)0x13DAE28;
    if (!ctx) return;
    typedef void *(__cdecl *pfnPoolAlloc)(DWORD, DWORD, DWORD);
    pfnPoolAlloc pool = (pfnPoolAlloc)0x560E10;
    DWORD wrap = (DWORD)pool(0x10, 4, ctx);
    if (!wrap) { logf("SIGN-SEED pool wrapper null"); return; }
    DWORD obj = (DWORD)pool(0x94, 4, ctx);
    if (!obj) { logf("SIGN-SEED pool obj null wrap=%08X", wrap); return; }
    sign_obj_ctor_call(obj);  // B2c-137: passes obj in ESI (fixes live entry corruption & type22=255)
    DWORD e20 = 0, e24a = 0, e24b = 0, e2C = 0, e30 = 0, e34 = 0, e38 = 0, e3C = 0, e40 = 0, e4 = 0, e88 = 0;
    diag_rd32(entry + 0x20, &e20);
    diag_rd32(entry + 0x24, &e24a);
    diag_rd32(entry + 0x28, &e24b);
    diag_rd32(entry + 0x2C, &e2C);
    diag_rd32(entry + 0x30, &e30);
    diag_rd32(entry + 0x34, &e34);
    diag_rd32(entry + 0x38, &e38);
    diag_rd32(entry + 0x3C, &e3C);
    diag_rd32(entry + 0x40, &e40);
    diag_rd32(entry + 4, &e4);
    diag_rd32(entry + 0x88, &e88);
    __try {
        *(DWORD *)(ULONG_PTR)(wrap + 0) = entry;
        *(DWORD *)(ULONG_PTR)(wrap + 4) = obj;
        *(BYTE *)(ULONG_PTR)(wrap + 8) = 0;
        *(BYTE *)(ULONG_PTR)(wrap + 9) = (BYTE)e88;
        *(DWORD *)(ULONG_PTR)(wrap + 0xC) = 0;
        *(DWORD *)(ULONG_PTR)(obj + 0) = obj;
        *(DWORD *)(ULONG_PTR)(obj + 4) = e20;
        *(DWORD *)(ULONG_PTR)(obj + 8) = e24a;
        *(DWORD *)(ULONG_PTR)(obj + 0xC) = e24b;
        *(DWORD *)(ULONG_PTR)(obj + 0x10) = e2C;
        *(DWORD *)(ULONG_PTR)(obj + 0x14) = e30;
        *(DWORD *)(ULONG_PTR)(obj + 0x18) = e34;
        *(WORD *)(ULONG_PTR)(obj + 0x1C) = (WORD)e38;
        *(WORD *)(ULONG_PTR)(obj + 0x1E) = (WORD)e3C;
        *(WORD *)(ULONG_PTR)(obj + 0x20) = (WORD)e40;
        *(BYTE *)(ULONG_PTR)(obj + 0x22) = (BYTE)e4;
    } __except (EXCEPTION_EXECUTE_HANDLER) { logf("SIGN-SEED field stores faulted"); return; }
    sign_name_copy(obj + 0x24, entry + 8);
    __try { memcpy((void *)(ULONG_PTR)(obj + 0x48), (void *)(ULONG_PTR)(entry + 0x44), 0x40); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    DWORD node2 = (DWORD)pool(0xC, 4, ctx);
    if (!node2) { logf("SIGN-SEED pool node null"); return; }
    __try {
        DWORD prev = *(DWORD *)(ULONG_PTR)(sent70 + 4);
        *(DWORD *)(ULONG_PTR)(node2 + 0) = sent70;
        *(DWORD *)(ULONG_PTR)(node2 + 4) = prev;
        *(DWORD *)(ULONG_PTR)(node2 + 8) = wrap;
        *(DWORD *)(ULONG_PTR)(sent70 + 4) = node2;
        *(DWORD *)(ULONG_PTR)(prev + 0) = node2;
        (*(volatile DWORD *)(ULONG_PTR)(g_pSosDb + 0x74))++;
    } __except (EXCEPTION_EXECUTE_HANDLER) { logf("SIGN-SEED link faulted"); return; }
    logf("SIGN-SEED OK entry=%08X wrap=%08X obj=%08X pair=%08X/%08X (B2c-135)", entry, wrap, obj, g_ackPair0, g_ackPair1);
    register_sign_obj(entry, wrap, obj);  // B2c-135: register immediately on fallback seed too
    InterlockedExchange(&g_ackPending, 0);
}
// B2c-135: clear cached sign/summon state on XSessionDelete so repeated auto-summons work cleanly.
static void coop_bonfire_reset_state();  // fwd, defined below (B2c-138)
static void reset_summon_state() {
    InterlockedIncrement(&g_sessionGen);
    InterlockedExchange(&g_sessSentOnce, 0);
    InterlockedExchange(&g_sessAccepted, 0);
    InterlockedExchange(&g_ackPending, 0);
    InterlockedExchange(&g_signPending, 0);
    g_signCopyObj = 0;
    g_signCopyMgr = 0;
    g_ackEntry = 0;
    g_ackPair0 = 0xFFFFFFFF;
    g_ackPair1 = 0xFFFFFFFF;
    g_lastRegPair0 = 0xFFFFFFFF;
    g_lastRegPair1 = 0xFFFFFFFF;
    g_summonPair0 = 0xFFFFFFFF;
    g_summonPair1 = 0xFFFFFFFF;
    g_capEntry = 0;
    g_capPair0 = 0xFFFFFFFF;
    g_capPair1 = 0xFFFFFFFF;
    g_lastSentPair0 = 0xFFFFFFFF;
    g_lastSentPair1 = 0xFFFFFFFF;
    memset(g_signs, 0, sizeof(g_signs));
    for (int i = 0; i < MAX_PEERS; i++) {
        g_rt[i].lastSentPair0 = 0xFFFFFFFF;
        g_rt[i].lastSentPair1 = 0xFFFFFFFF;
        g_rt[i].signSends = 0;
        g_rt[i].signAge = 0;
        g_rt[i].signGen = g_sessionGen;
    }
    coop_bonfire_reset_state();  // B2c-138
    logf("COOP-RESET summon/sign state cleared on XSessionDelete (gen=%ld, B2c-142)", (long)g_sessionGen);
}
// B2c-45/142: serialize natural viewer request DDC1E0 for up to 3 White Phantoms (4 players total).
static void peer_summon_request_check() {
    DWORD now = GetTickCount();
    // Clear ack bit on any registered live sign entry
    for (int i = 0; i < 8; i++) {
        if (!g_signs[i].used || !g_signs[i].regDone || !g_signs[i].entry) continue;
        if (!sos_entry_is_live(g_signs[i].entry, g_signs[i].pair0, g_signs[i].pair1)) {
            g_signs[i].entry = 0;
        } else {
            DWORD b8 = 0xFF;
            if (diag_rd32(g_signs[i].entry + 0x8B, &b8) && (b8 & 0xFF) == 1) {
                __try { *(BYTE *)(ULONG_PTR)(g_signs[i].entry + 0x8B) = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }
        }
    }
    if (!g_coopAutoSummon) return;
    if (g_lastSummonCallTick && (now - g_lastSummonCallTick) < 500u) return;
    for (int i = 0; i < 8; i++) {
        SignTrack &st = g_signs[i];
        if (!st.used || !st.regDone || st.summonDone) continue;
        if (sign_pair_already_summoned(st.pair0, st.pair1)) { st.summonDone = true; continue; }
        if (!st.copyObj || !st.copyMgr) continue;
        DWORD ty = 0xFF, fl = 0;
        if (!diag_rd32(st.copyObj + 0x22, &ty) || !diag_rd32(st.copyObj + 0x23, &fl)) continue;
        if ((ty & 0xFF) != 0 || (fl & 0xFF) != 1) continue;
        DWORD mgr = st.copyMgr;
        DWORD m50 = 0, m54 = 0, m5c = 0, m160 = 0, m164 = 0, st88 = 0;
        diag_rd32(mgr + 0x50, &m50);
        diag_rd32(mgr + 0x54, &m54);
        diag_rd32(mgr + 0x5C, &m5c);
        diag_rd32(mgr + 0x160, &m160);
        diag_rd32(mgr + 0x164, &m164);
        diag_rd32(st.copyObj + 0x88, &st88);
        DWORD gmgr = *(DWORD *)0x13DFE4C;
        DWORD gm90 = 0, gm94 = 0;
        if (gmgr) {
            diag_rd32(gmgr + 0x90, &gm90);
            diag_rd32(gmgr + 0x94, &gm94);
        }
        DWORD netman = *(DWORD *)0x13DAAD0;
        DWORD sub = 0, subTick = 0xFFFFFFFF, sub4 = 0;
        if (netman) {
            diag_rd32(netman + 0xBEC, &sub);
            if (sub) {
                diag_rd32(sub + 0x14, &subTick);
                diag_rd32(sub + 4, &sub4);
            }
        }
        logf("SUMMON-REQ slot=%d pair=%08X/%08X copy=%08X mgr=%08X state88=%08X mgr50=%08X mgr164=%d gmgr90=%d gmgr94=%d subTick=%d gate1pass=%d (B2c-142)",
             i, st.pair0, st.pair1, st.copyObj, mgr, st88, m50, (int)m164, (int)gm90, (int)(gm94 & 0xFF), (int)subTick, ((int)subTick < (int)gm90) ? 1 : 0);
        if (m50 == 0) {
            __try { *(DWORD *)(ULONG_PTR)(mgr + 0x50) = 1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            logf("SUMMON-FIX mgr+0x50 was 0 -> 1 (branch A gate)");
        }
        if (gmgr && (gm94 & 0xFF) == 0) {
            __try { *(DWORD *)(ULONG_PTR)(gmgr + 0x94) = 3; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            logf("SUMMON-FIX gmgr+0x94 was %d -> 3 (viewer summon-wait)", (int)(gm94 & 0xFF));
        }
        st.summonDone = true;
        g_summonPair0 = st.pair0;
        g_summonPair1 = st.pair1;
        g_lastSummonCallTick = now;
        sign_pair_mark_summoned(st.pair0, st.pair1);
        InterlockedExchange(&g_sessSentOnce, 0);
        InterlockedExchange(&g_sessAccepted, 0);
        summon_ddc1e0_call(st.copyObj, mgr);
        logf("SUMMON-REQ DDC1E0 called slot=%d copy=%08X mgr=%08X tid=%lu (B2c-142)", i, st.copyObj, mgr, GetCurrentThreadId());
        break;
    }
}
static void payload_list_walk_log(const char *tag, DWORD cont, DWORD listOff);  // fwd, defined with B2c-26 hooks
static void peer_payload_diag() {  // B2c-26: broadcast/db payload list membership + queue fronts
    DWORD mgrB = *(DWORD *)0x13E0824;
    DWORD cont = 0;
    if (mgrB && diag_rd32(mgrB + 0xB60, &cont) && cont) payload_list_walk_log("PAYLOAD-DIAG bcast", cont, 0x10);
    if (g_pSosDb) payload_list_walk_log("PAYLOAD-DIAG db10", g_pSosDb, 0x10);
}
// B2c-135: unlock Estus Flask (EquipParamGoods rows 200..215, +0x44 |= 0x04 enable_white) for White Phantoms.
static DWORD g_estusPatchedHdr = 0;
static void coop_estus_param_check() {
    if (!g_coopEstus) return;
    DWORD repo = 0, capCnt = 0, cap = 0, hdr = 0;
    if (!diag_rd32(0x013DABE4, &repo) || repo <= 0x10000 || repo >= 0x7FFF0000) return;
    if (!diag_rd32(repo + 0x74, &capCnt) || (int)capCnt <= 0) return;
    if (!diag_rd32(repo + 0x78, &cap) || cap <= 0x10000 || cap >= 0x7FFF0000) return;
    if (!diag_rd32(cap + 0x20, &hdr) || hdr <= 0x10000 || hdr >= 0x7FFF0000) return;
    if (hdr == g_estusPatchedHdr) return;
    DWORD hdr8 = 0;
    if (!diag_rd32(hdr + 8, &hdr8)) return;
    WORD count = (WORD)((hdr8 >> 16) & 0xFFFF);
    if (count == 0 || count > 4096) return;
    int patched = 0;
    for (WORD i = 0; i < count; i++) {
        DWORD id = 0, dataOff = 0;
        if (!diag_rd32(hdr + 0x30 + (DWORD)i * 12, &id)) break;
        if (!diag_rd32(hdr + 0x30 + (DWORD)i * 12 + 4, &dataOff)) break;
        if (id >= 200 && id <= 215 && dataOff >= 0x30 && dataOff < 0x100000) {
            __try {
                *(BYTE *)(ULONG_PTR)(hdr + dataOff + 0x44) |= 0x04;  // enable_white = 1
                patched++;
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
    }
    if (patched > 0) {
        g_estusPatchedHdr = hdr;
        logf("ESTUS-PATCH applied rows=%d hdr=%08X (B2c-135)", patched, hdr);
    }
}
// B2c-138/142: synchronized Co-op bonfire rest — wait for ALL active co-op peers (LAN + WAN, up to 4 players).
static SOCKET g_bfSock = INVALID_SOCKET;
static bool g_bfSockTried = false;
static DWORD g_bfLastEntityId = 0;
static DWORD g_bfPendingEstus = 10;
static volatile LONG g_bfSyncCommitting = 0;
static int g_bfCommittedThisRest = 0;
static int g_bfPeerSeated[MAX_PEERS] = {0};
static DWORD g_bfPeerLastTick[MAX_PEERS] = {0};
static DWORD g_bfLastSendTick = 0;
static int g_bfLastLocalSeated = -1;
static DWORD g_bfSeq = 0;
static BYTE *g_d8172fTramp = NULL;
static BYTE *g_ff92b2Tramp = NULL;
static BYTE *g_e74440Tramp = NULL;
static const DWORD kD8172FSkip = 0x00D81739;
static const DWORD kFF92B2Skip = 0x00FF92BC;
struct BfSyncPkt {
    DWORD magic;      // 0x46424C58 ('XLBF')
    BYTE seated;
    BYTE inCoop;
    WORD pad;
    DWORD bonfireId;
    DWORD seq;
};
static void coop_bonfire_reset_state() {
    g_bfCommittedThisRest = 0;
    for (int i = 0; i < MAX_PEERS; i++) g_bfPeerSeated[i] = 0;
    g_bfLastLocalSeated = -1;
}
static int coop_remote_player_count() {
    DWORD sm = 0, st = 0, gm = 0, bec = 0, cnt = 0;
    if (!diag_rd32(0x013DFE4C, &sm) || sm <= 0x10000 || sm >= 0x7FFF0000) return 0;
    if (!diag_rd32(sm + 0x94, &st) || (st != 3 && st != 6)) return 0;
    if (!diag_rd32(0x013DAAD0, &gm) || gm <= 0x10000 || gm >= 0x7FFF0000) return 0;
    if (!diag_rd32(gm + 0xBEC, &bec) || bec <= 0x10000 || bec >= 0x7FFF0000) return 0;
    if (!diag_rd32(bec + 0x10, &cnt) || cnt < 2) return 0;
    int rem = (int)cnt - 1;
    return (rem > MAX_PEERS) ? MAX_PEERS : rem;
}
static bool coop_is_in_session() {
    return coop_remote_player_count() >= 1;
}
// cdecl 0x00C01310(bonfireEntityId) -> Estus target count (5/10/15/20).
__declspec(naked) static DWORD bonfire_estus_count_call(DWORD entityId) {
    __asm {
        push dword ptr [esp + 4]
        mov eax, 0x00C01310
        call eax
        add esp, 4
        ret
    }
}
// 0x00E74440(eax=estusCount, edi=PlayerIns*) -> plain ret at 0x00E744B9.
__declspec(naked) static DWORD bonfire_regene_call(DWORD estusCount, DWORD playerIns) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov eax, dword ptr [esp + 0x14]
        mov edi, dword ptr [esp + 0x18]
        mov ecx, dword ptr [g_e74440Tramp]
        test ecx, ecx
        jnz bf_have_tramp
        mov ecx, 0x00E74440
    bf_have_tramp:
        call ecx
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
// B2c-139: tick-thread dynamic peer reconnect tracking
static LONG    s_appliedPeerGen = 0;
static IN_ADDR s_connectedIp = {0};
static WORD    s_connectedPort = 0;

static void peer_update_live_guid(const char *peerName) {
    memset(g_fakeGuid, 0, 16);
    size_t n = strlen(peerName);
    if (n > 15) n = 15;
    memcpy(g_fakeGuid, peerName, n);
    if (g_fakeSosPayload) {
        DWORD pg = 0;
        if (diag_rd32(g_fakeSosPayload + 0x10, &pg) && pg > 0x10000 && pg < 0x7FFF0000) {
            __try { memcpy((void *)(ULONG_PTR)pg, g_fakeGuid, 16); } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
    }
    if (g_fakeNodeInfo) {
        DWORD pi = g_fakeNodeInfo + 0x8C;
        __try { memcpy((void *)(ULONG_PTR)pi, g_fakeGuid, 16); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
}

static DWORD peer_find_existing_tport_entry(DWORD t, const BYTE targetSockaddr[16], DWORD *idxOut) {
    if (!t) return 0;
    DWORD beg = 0, end = 0;
    if (!diag_rd32(t + 0xC, &beg) || !diag_rd32(t + 0x10, &end) || !beg || end <= beg) return 0;
    DWORD count = (end - beg) / 4;
    if (count > 64) count = 64;
    for (DWORD i = 0; i < count; i++) {
        DWORD ent = 0, st = 3;
        if (!diag_rd32(beg + i * 4, &ent) || !ent) continue;
        if (!diag_rd32(ent + 0x20, &st) || st == 3) continue;
        BYTE addr16[16] = {0};
        bool ok = false;
        __try { memcpy(addr16, (const void *)(ULONG_PTR)(ent + 0x10), 16); ok = true; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        if (ok && memcmp(addr16, targetSockaddr, 8) == 0) {
            if (idxOut) *idxOut = i;
            return ent;
        }
    }
    return 0;
}

// B2c-139: silently grant White Sign Soapstone (ID 100) + first-frame Asylum PlayRegion fix
static void coop_starter_soapstone_check() {
    static DWORD g_soapstoneLastTick = 0;
    DWORD now = GetTickCount();
    if (g_soapstoneLastTick && (now - g_soapstoneLastTick) < 1000u) return;
    g_soapstoneLastTick = now;

    DWORD worldEventMan = 0;
    if (!diag_rd32(0x013DFDB0, &worldEventMan) || worldEventMan <= 0x10000 || worldEventMan >= 0x7FFF0000) return;

    DWORD wcm = 0, playerIns = 0;
    if (!diag_rd32(0x013DFC64, &wcm) || wcm <= 0x10000 || wcm >= 0x7FFF0000) return;
    if (!diag_rd32(wcm + 0x3C, &playerIns) || playerIns <= 0x10000 || playerIns >= 0x7FFF0000) return;

    DWORD mapId = 0xFFFFFFFFu;
    if (!diag_rd32(playerIns + 0x448, &mapId) || mapId == 0xFFFFFFFFu) return;
    BYTE area = (BYTE)((mapId >> 24) & 0xFF);
    if (area < 10 || area > 18) return;

    if (g_coopAsylum && ((mapId >> 16) & 0xFFFF) == 0x1201) {
        DWORD curRegion = 0;
        if (diag_rd32(playerIns + 0x284, &curRegion) && (int)curRegion < 0) {
            __try { *(DWORD *)(ULONG_PTR)(playerIns + 0x284) = 181000u; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            static volatile LONG s_firstAsylumLog = 0;
            if (InterlockedIncrement(&s_firstAsylumLog) <= 3)
                logf("COOP-ASYLUM initial playRegion %d -> 181000 mapId=%08X (B2c-139)", (int)curRegion, mapId);
        }
    }

    if (!g_coopStarterSoapstone) return;

    DWORD gameDataMan = 0, playerGameData = 0;
    if (!diag_rd32(0x013DAD30, &gameDataMan) || gameDataMan <= 0x10000 || gameDataMan >= 0x7FFF0000) return;
    if (!diag_rd32(gameDataMan + 0x08, &playerGameData) || playerGameData <= 0x10000 || playerGameData >= 0x7FFF0000) return;

    DWORD equipGameData = playerGameData + 0x1B8;
    DWORD equipInvData  = playerGameData + 0x2C0;
    DWORD fl188 = 0, invArr = 0;
    if (!diag_rd32(equipGameData + 0x188, &fl188) || (fl188 & 0xFF) == 0) return;
    if (!diag_rd32(equipInvData + 0x1C, &invArr) || invArr <= 0x10000 || invArr >= 0x7FFF0000) return;

    typedef BYTE (__stdcall *pfnHasItemInv)(DWORD itemType, int itemId);
    typedef int  (__stdcall *pfnFindItemBox)(void *repoData, DWORD itemType, int itemId);
    typedef int  (__stdcall *pfnAddItem)(void *equipGameData, DWORD category, int itemId,
                                         int count, DWORD checkTrophy, DWORD skipAutoEquip);

    __try {
        if (((pfnHasItemInv)0x00D87B80)(0x40000000u, 100) != 0) return;
        DWORD repoData = 0;
        if (diag_rd32(playerGameData + 0x420, &repoData) && repoData > 0x10000 && repoData < 0x7FFF0000) {
            if (((pfnFindItemBox)0x00C22400)((void *)(ULONG_PTR)repoData, 0x40000000u, 100) >= 0) return;
        }
        int r = ((pfnAddItem)0x00C332E0)((void *)(ULONG_PTR)equipGameData, 0x40000000u, 100, 1, 0, 0);
        logf("STARTER-SOAPSTONE granted ID=100 mapId=%08X pgd=%08X ret=%d (B2c-139)", mapId, playerGameData, r);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        logf("STARTER-SOAPSTONE exception mapId=%08X pgd=%08X (B2c-139)", mapId, playerGameData);
    }
}

static void coop_bonfire_sync_tick(const PeerTableSnapshot *ts) {
    if (!g_online || !g_coopBonfireSync) return;
    if (!g_bfSockTried) {
        g_bfSockTried = true;
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s != INVALID_SOCKET) {
            BOOL reuse = TRUE;
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
            disable_udp_connreset(s);
            u_long nb = 1;
            ioctlsocket(s, FIONBIO, &nb);
            sockaddr_in sin;
            memset(&sin, 0, sizeof(sin));
            sin.sin_family = AF_INET;
            sin.sin_addr.s_addr = htonl(INADDR_ANY);
            WORD bfPort = xlp_bonfire_port(g_listenPort);
            sin.sin_port = htons(bfPort);
            if (bind(s, (const sockaddr *)&sin, sizeof(sin)) == 0) {
                g_bfSock = s;
                logf("BONFIRE-SYNC UDP bound port=%u (B2c-142)", (unsigned)bfPort);
            } else {
                logf("BONFIRE-SYNC UDP bind FAILED port=%u err=%d (B2c-142)", (unsigned)bfPort, WSAGetLastError());
                closesocket(s);
            }
        }
    }
    DWORD menuMan = 0, b7dc = 0;
    int localSeated = 0;
    if (diag_rd32(0x013DFDE8, &menuMan) && menuMan > 0x10000 && menuMan < 0x7FFF0000) {
        if (diag_rd32(menuMan + 0x7DC, &b7dc) && (b7dc & 0xFF) != 0) localSeated = 1;
    }
    int remoteCnt = coop_remote_player_count();
    int inCoop = (remoteCnt >= 1) ? 1 : 0;
    DWORD now = GetTickCount();
    // 1. Drain LAN bonfire sync packets
    if (g_bfSock != INVALID_SOCKET) {
        for (int k = 0; k < 24; k++) {
            BfSyncPkt rx;
            sockaddr_in from;
            int flen = sizeof(from);
            int r = recvfrom(g_bfSock, (char *)&rx, sizeof(rx), 0, (sockaddr *)&from, &flen);
            if (r == (int)sizeof(BfSyncPkt) && rx.magic == 0x46424C58) {
                int pi = rt_find_peer_by_ip(from.sin_addr);
                if (pi < 0) {
                    int sslot = (int)(ntohs(from.sin_port) - 3520);
                    if (sslot >= 0 && sslot < 4) {
                        for (int j = 0; j < MAX_PEERS; j++) {
                            if (ts->peers[j].active && (int)xlp_slot_from_port(ts->peers[j].port) == sslot) { pi = j; break; }
                        }
                    }
                }
                if (pi >= 0 && pi < MAX_PEERS) {
                    g_bfPeerSeated[pi] = (rx.seated != 0) ? 1 : 0;
                    g_bfPeerLastTick[pi] = now;
                }
            } else if (r <= 0) {
                break;
            }
        }
    }
    // 2. Drain WAN bonfire sync packets
    for (int k = 0; k < 24; k++) {
        BYTE wbuf[64];
        IN_ADDR fromVirt = {0};
        int wn = wan_bf_pop(wbuf, sizeof(wbuf), &fromVirt);
        if (wn <= 0) break;
        if (wn == (int)sizeof(BfSyncPkt)) {
            const BfSyncPkt *rx = (const BfSyncPkt *)wbuf;
            if (rx->magic == 0x46424C58) {
                int pi = rt_find_peer_by_ip(fromVirt);
                if (pi >= 0 && pi < MAX_PEERS) {
                    g_bfPeerSeated[pi] = (rx->seated != 0) ? 1 : 0;
                    g_bfPeerLastTick[pi] = now;
                }
            }
        }
    }
    // Expire stale peer seated states & broadcast our state to all active peers
    int activeCoopPeers = 0, seatedPeers = 0;
    bool shouldSend = (localSeated != g_bfLastLocalSeated || (now - g_bfLastSendTick) >= 150);
    BfSyncPkt tx;
    memset(&tx, 0, sizeof(tx));
    tx.magic = 0x46424C58;
    tx.seated = (BYTE)localSeated;
    tx.inCoop = (BYTE)inCoop;
    tx.bonfireId = g_bfLastEntityId;
    if (shouldSend) tx.seq = ++g_bfSeq;
    for (int i = 0; i < MAX_PEERS; i++) {
        const PeerSlot &p = ts->peers[i];
        if (!p.active) { g_bfPeerSeated[i] = 0; continue; }
        if (g_bfPeerSeated[i] && (now - g_bfPeerLastTick[i]) > 2500) g_bfPeerSeated[i] = 0;
        activeCoopPeers++;
        if (g_bfPeerSeated[i]) seatedPeers++;
        if (shouldSend) {
            if (p.route == ROUTE_WAN && p.wanAddr.sin_addr.s_addr != 0) {
                wan_send_mux_raw(p.wanAddr, XLP_CHAN_BONFIRE, XLP_CHAN_BONFIRE, &tx, sizeof(tx));
            } else if (g_bfSock != INVALID_SOCKET && p.ip.s_addr != 0) {
                sockaddr_in dst;
                memset(&dst, 0, sizeof(dst));
                dst.sin_family = AF_INET;
                dst.sin_addr = p.ip;
                dst.sin_port = htons(xlp_bonfire_port(p.port));
                sendto(g_bfSock, (const char *)&tx, sizeof(tx), 0, (const sockaddr *)&dst, sizeof(dst));
            }
        }
    }
    if (shouldSend) {
        g_bfLastLocalSeated = localSeated;
        g_bfLastSendTick = now;
    }
    int requiredPeers = (remoteCnt > activeCoopPeers) ? remoteCnt : activeCoopPeers;
    if (!inCoop || !localSeated || requiredPeers == 0 || seatedPeers < requiredPeers) {
        g_bfCommittedThisRest = 0;
        return;
    }
    if (g_bfCommittedThisRest) return;
    g_bfCommittedThisRest = 1;
    DWORD wcm = 0, playerIns = 0;
    if (!diag_rd32(0x013DFC64, &wcm) || wcm <= 0x10000 || wcm >= 0x7FFF0000) return;
    if (!diag_rd32(wcm + 0x3C, &playerIns) || playerIns <= 0x10000 || playerIns >= 0x7FFF0000) return;
    DWORD estus = g_bfPendingEstus;
    if (g_bfLastEntityId) {
        DWORD c = bonfire_estus_count_call(g_bfLastEntityId);
        if (c >= 5 && c <= 20) estus = c;
    }
    if (estus < 5 || estus > 20) estus = 10;
    InterlockedExchange(&g_bfSyncCommitting, 1);
    bonfire_regene_call(estus, playerIns);
    DWORD cur2cc = 1;
    if (diag_rd32(wcm + 0x2CC, &cur2cc) && cur2cc == 0) {
        __try { *(DWORD *)(ULONG_PTR)(wcm + 0x2CC) = 1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    InterlockedExchange(&g_bfSyncCommitting, 0);
    logf("BONFIRE-SYNC committed! localSeated=1 seatedPeers=%d/%d bonfireId=%08X estus=%u prev2CC=%u (B2c-142)",
         seatedPeers, requiredPeers, g_bfLastEntityId, (unsigned)estus, (unsigned)cur2cc);
}
static void rt_stage_out(int idx) {
    PeerRuntime &rt = g_rt[idx];
    g_activePeerIdx = idx;
    g_fakeNodeInfo = rt.fakeNodeInfo;
    g_fakeSosPayload = rt.fakeSosPayload;
    g_fakeEntry = rt.fakeEntry;
    g_bcastPayload = rt.bcastPayload;
    g_connectEntry = rt.connectEntry;
    g_connectIdx = rt.connectIdx;
    g_connectDone = rt.connectDone;
    g_peerCreated = rt.created;
    g_bcastRegDone = rt.bcastRegDone;
    g_injectSeen = rt.injectSeen;
    g_peerTickCount = rt.tickCount;
    g_lastSentPkt = rt.lastSentPkt;
    memcpy(g_fakeGuid, rt.fakeGuid, 16);
    memcpy(g_peerSockaddr, rt.peerSockaddr, 16);
    g_pFakeGuid = (DWORD)g_fakeGuid;
    g_pPeerSockaddr = (DWORD)g_peerSockaddr;
}
static int peer_prepare() {
    rt_init_defaults();
    PeerTableSnapshot ts;
    peer_get_table_snapshot(&ts);
    coop_estus_param_check();
    coop_starter_soapstone_check();
    if (!g_online) return 0;
    coop_bonfire_sync_tick(&ts);
    if (g_autoDiscover && ts.activeCount == 0) return 0;
    BYTE *mgrB = *(BYTE **)0x13E0824;
    if (!mgrB) return 0;
    DWORD lvl = 0xFFFFFFFF;
    if (!diag_rd32((DWORD)(mgrB + 0xA10), &lvl) || lvl == 0xFFFFFFFF) return 0;
    DWORD ctx = *(DWORD *)0x13DAE28;
    if (!ctx) return 0;
    DWORD sosDb = 0, db30 = 0;
    if (!diag_rd32((DWORD)(mgrB + 0xB38), &sosDb) || !sosDb) return 0;
    if (!diag_rd32((DWORD)(mgrB + 0xB30), &db30) || !db30) return 0;
    g_pMgrB = (DWORD)mgrB;
    g_pSosDb = sosDb;
    g_pCtx = ctx;
    {
        static int mgrLogged = 0;
        if (!mgrLogged) {
            DWORD mgr = *(DWORD *)0x13C4D14;
            g_mgrSingleton = mgr;
            if (mgr) {
                DWORD s78 = 0, g80 = 0, g88 = 0;
                diag_rd32(mgr + 0x78, &s78);
                diag_rd32(mgr + 0x80, &g80);
                diag_rd32(mgr + 0x88, &g88);
                logf("MGR singleton=%08X search78=%08X gate80=%08X gate88=%08X facade5C=%08X", mgr, (unsigned)s78, (unsigned)g80, (unsigned)g88, mgr + 0x5C);
                mgrLogged = 1;
            }
        }
    }
    // Round-robin selection across all active peers (up to MAX_PEERS = 3 -> 4 players total)
    int start = (int)(InterlockedIncrement(&g_rrPeerCursor) % MAX_PEERS);
    int idx = -1;
    for (int off = 0; off < MAX_PEERS; off++) {
        int cand = (start + off) % MAX_PEERS;
        if (ts.peers[cand].active) { idx = cand; break; }
    }
    if (idx < 0) return 0;
    const PeerSlot &p = ts.peers[idx];
    PeerRuntime &rt = g_rt[idx];
    IN_ADDR targetIna = (p.route == ROUTE_WAN) ? p.virtualIna : (p.virtualIna.s_addr ? p.virtualIna : p.ip);
    WORD targetPort = p.port ? p.port : 3074;
    const char *peerName = p.name[0] ? p.name : (strcmp(g_myName, "Player1") == 0 ? "Player2" : "Player1");

    // Re-sync live endpoint & sockaddr for this peer
    g_connectIpBE = ntohl(targetIna.s_addr);
    g_connectPortNet = (unsigned)targetPort + 4; // Stride-4: 6004 -> listenPort+4
    {
        sockaddr_in *sin = (sockaddr_in *)rt.peerSockaddr;
        memset(rt.peerSockaddr, 0, 16);
        sin->sin_family = AF_INET;
        sin->sin_port = htons((WORD)(targetPort + 4));
        sin->sin_addr = targetIna;
    }
    if (p.gen != rt.appliedGen) {
        bool wasApplied = (rt.appliedGen != 0);
        rt.appliedGen = p.gen;
        if (wasApplied && rt.created) {
            bool epChanged = (rt.connectedIp.s_addr != targetIna.s_addr) || (rt.connectedPort != targetPort);
            char pip[16]; fmt_ip(targetIna, pip);
            logf("PEER[%d]-RECONNECT gen=%ld peer=%s:%u route=%d name=%s epChanged=%d (B2c-142)",
                 idx, (long)p.gen, pip, (unsigned)targetPort, (int)p.route, peerName, (int)epChanged);
            memset(rt.fakeGuid, 0, 16);
            { size_t n = strlen(peerName); if (n > 15) n = 15; memcpy(rt.fakeGuid, peerName, n); }
            if (rt.fakeSosPayload) {
                DWORD pg = 0;
                if (diag_rd32(rt.fakeSosPayload + 0x10, &pg) && pg > 0x10000 && pg < 0x7FFF0000) {
                    __try { memcpy((void *)(ULONG_PTR)pg, rt.fakeGuid, 16); } __except (EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
            if (rt.fakeNodeInfo) {
                __try { memcpy((void *)(ULONG_PTR)(rt.fakeNodeInfo + 0x8C), rt.fakeGuid, 16); } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }
            rt.tickCount = 1500;
            if (epChanged && g_tport6004) {
                DWORD reuseIdx = 0;
                DWORD existing = peer_find_existing_tport_entry(g_tport6004, rt.peerSockaddr, &reuseIdx);
                if (existing) {
                    DWORD descA = 0;
                    if (diag_rd32(existing + 8, &descA) && descA) {
                        __try { *(DWORD *)(ULONG_PTR)(descA + 0x44) = 2; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    }
                    rt.connectIdx = reuseIdx;
                    InterlockedExchange((volatile LONG *)&rt.connectEntry, (LONG)existing);
                    InterlockedExchange(&rt.connectDone, 1);
                    rt.connectedIp = targetIna;
                    rt.connectedPort = targetPort;
                    logf("PEER[%d]-RECONNECT reused existing tport6004 idx=%lu entry=%08X (B2c-142)", idx, (unsigned long)reuseIdx, existing);
                } else {
                    InterlockedExchange(&rt.connectDone, 0);
                    rt.lastSentPkt = 0;
                }
            }
        }
    }
    rt_stage_out(idx);
    if (rt.created) {
        if (rt.connectDone && rt.connectEntry) {
            DWORD cst = 0xFFFFFFFF, cfam = 0;
            diag_rd32(rt.connectEntry + 0x20, &cst);
            diag_rd32(rt.connectEntry + 0x10, &cfam);
            if (cst == 3 || (cfam & 0xFFFF) == 0) {
                logf("CONNECT[%d] entry dead st=%d fam=%u -> will reconnect", idx, (int)cst, cfam & 0xFFFF);
                InterlockedExchange(&rt.connectDone, 0);
                InterlockedExchange((volatile LONG *)&rt.connectEntry, 0);
                rt.lastSentPkt = 0;
            }
        }
        if (rt.connectDone && rt.connectEntry) {
            DWORD descA = 0, d44 = 0xFFFFFFFF, d34 = 0, d38 = 0;
            diag_rd32(rt.connectEntry + 8, &descA);
            if (descA) {
                diag_rd32(descA + 0x44, &d44);
                if (d44 != 2) {
                    diag_rd32(descA + 0x34, &d34);
                    diag_rd32(descA + 0x38, &d38);
                    static volatile LONG fixlog = 0;
                    if (InterlockedIncrement(&fixlog) <= 10)
                        logf("DESCA-FIX[%d] descA=%08X +0x44=%d +0x34=%08X cap38=%X -> set +0x44=2", idx, descA, (int)d44, d34, d38);
                    __try { *(DWORD *)(ULONG_PTR)(descA + 0x44) = 2; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
        }
        if (rt.fakeNodeInfo && !rt.bcastRegDone) {
            DWORD bcast = 0, cont = 0, b4 = 0, b8 = 0;
            diag_rd32(rt.fakeNodeInfo + 0x48, &bcast);
            if (bcast && g_pMgrB) {
                diag_rd32(g_pMgrB + 0xB60, &cont);
                diag_rd32(bcast + 4, &b4);
                diag_rd32(bcast + 8, &b8);
                if (cont && b4 == cont && !(b8 & 1)) {
                    DWORD r = bcast_register_call(cont, bcast);
                    __try { *(BYTE *)(ULONG_PTR)(bcast + 8) |= 1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    rt.bcastPayload = bcast;
                    g_bcastPayload = bcast;
                    InterlockedExchange(&rt.bcastRegDone, 1);
                    DWORD cnt14 = 0;
                    diag_rd32(cont + 0x14, &cnt14);
                    logf("BCAST-REG[%d] cont=%08X bcast=%08X result=%08X count14=%d", idx, cont, bcast, r, (int)cnt14);
                }
            }
        }
        rt.tickCount++;
        if (rt.fakeEntry && g_pSosDb) {
            DWORD vt = 0, sent = 0, first = 0, node = 0, found = 0;
            diag_rd32(rt.fakeEntry, &vt);
            if (vt == 0x122CBFC && diag_rd32(g_pSosDb + 0x24, &sent) && sent && diag_rd32(sent, &first)) {
                node = first;
                for (int vi = 0; vi < 128 && node && node != sent; vi++) {
                    DWORD ent = 0, nxt = 0;
                    diag_rd32(node + 8, &ent);
                    if (ent == rt.fakeEntry) { found = 1; break; }
                    diag_rd32(node, &nxt);
                    node = nxt;
                }
            }
            if (!found) {
                static volatile LONG staleLog = 0;
                if (InterlockedIncrement(&staleLog) <= 10)
                    logf("FAKE-STALE[%d] entry=%08X vt=%08X not in db list -> force recreate", idx, rt.fakeEntry, vt);
                rt.fakeEntry = 0;
                InterlockedExchange(&rt.created, 0);
                rt.tickCount = 1500;
            }
        }
        DWORD e = rt.fakeEntry;
        if (e) {
            DWORD t4 = 0, b89 = 0;
            if (diag_rd32(e + 4, &t4) && t4 == 7 && diag_rd32(e + 0x89, &b89) && (b89 & 0xFF) == 0) {
                __try { *(BYTE *)(ULONG_PTR)(e + 0x89) = 10; } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }
        }
        if (rt.fakeEntry) {
            DWORD t4u = 0;
            if (diag_rd32(rt.fakeEntry + 4, &t4u) && t4u == 7) {
                DWORD px = 0, py = 0, pz = 0, lv = 0;
                if (!rt.injectSeen && diag_rd32((DWORD)(mgrB + 0xA18), &px) && diag_rd32((DWORD)(mgrB + 0xA1C), &py) && diag_rd32((DWORD)(mgrB + 0xA20), &pz)) {
                    __try { *(DWORD *)(ULONG_PTR)(rt.fakeEntry + 0x24) = px; *(DWORD *)(ULONG_PTR)(rt.fakeEntry + 0x28) = py; *(DWORD *)(ULONG_PTR)(rt.fakeEntry + 0x2C) = pz; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    if (rt.fakeNodeInfo) {
                        DWORD pi = rt.fakeNodeInfo + 0x8C;
                        __try { *(DWORD *)(ULONG_PTR)(pi + 0x14) = px; *(DWORD *)(ULONG_PTR)(pi + 0x18) = py; *(DWORD *)(ULONG_PTR)(pi + 0x1C) = pz; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    }
                }
                if (diag_rd32((DWORD)(mgrB + 0xA30), &lv)) { __try { *(DWORD *)(ULONG_PTR)(rt.fakeEntry + 0x38) = lv; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
            }
        }
        if (rt.tickCount < 1500) {
            if (!g_facadeTried && g_pendingCount > 0) {
                DWORD mgr = *(DWORD *)0x13C4D14;
                DWORD search78 = 0;
                if (mgr && diag_rd32(mgr + 0x78, &search78) && search78) {
                    BYTE gate = 0; DWORD queue = 0, q28 = 0;
                    __try { gate = *(BYTE *)0x13C4DD4; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    queue = *(DWORD *)0x13C4DD8;
                    if (queue) diag_rd32(queue + 0x28, &q28);
                    logf("FACADE attempt pending=%ld mgr=%08X search=%08X gateDD4=%u queue=%08X queue28=%08X", (long)g_pendingCount, mgr, (unsigned)search78, gate, (unsigned)queue, (unsigned)q28);
                    if (!gate) { __try { *(BYTE *)0x13C4DD4 = 1; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
                    memset(g_vec60elem, 0, 0x60);
                    memset(g_sessionInfoBuf, 0, 0x3C);
                    { BYTE *kb = g_sessionInfoBuf; kb[0] = 0x80; for (int i = 1; i < 8; i++) kb[i] = (BYTE)((ts.nonce >> ((i - 1) * 8)) & 0xFF); }
                    fill_xnaddr_ex((XNADDR *)(g_sessionInfoBuf + 8), targetIna, targetPort, p.xuid);
                    memcpy(g_sessionInfoBuf + 44, &ts.key, 16);
                    memset(g_fakeLockCtl, 0, sizeof(g_fakeLockCtl));
                    g_fakeLockCtl[2] = (DWORD)fake_lock_stub;
                    g_fakeLockCtl[4] = (DWORD)fake_unlock_stub;
                    *(DWORD *)(g_vec60elem + 0x34) = (DWORD)g_sessionInfoBuf;
                    *(DWORD *)(g_vec60elem + 0x38) = 0x3C;
                    *(DWORD *)(g_vec60elem + 0x40) = (DWORD)g_fakeLockCtl;
                    g_vec60struct[0] = ctx;
                    g_vec60struct[1] = (DWORD)g_vec60elem;
                    g_vec60struct[2] = (DWORD)(g_vec60elem + 0x60);
                    g_vec60struct[3] = (DWORD)(g_vec60elem + 0x60);
                    g_pVec60 = (DWORD)g_vec60struct;
                    g_facadeThis = mgr + 0x5C;
                    InterlockedExchange(&g_facadeTried, 1);
                    return 5;
                }
            }
            if (!g_joinTried && g_facadeTried && g_mgrSingleton) {
                memset(g_joinDesc, 0, sizeof(g_joinDesc));
                memcpy(g_joinDesc + 0x28, g_sessionInfoBuf, 8);
                memcpy(g_joinDesc + 0x30, g_sessionInfoBuf, 0x3C);
                g_joinInner = (DWORD)g_joinDesc;
                g_joinArg1Holder = (DWORD)&g_joinInner;
                g_pJoinArg1 = (DWORD)&g_joinArg1Holder;
                logf("JOIN drive mgr=%08X arg1=%08X", g_mgrSingleton, (unsigned)g_pJoinArg1);
                InterlockedExchange(&g_joinTried, 1);
                return 6;
            }
            if (!g_factoryTried && g_qosHandlerSeen > 0 && peer_find_O()) {
                InterlockedExchange(&g_factoryTried, 1);
                return 7;
            }
            rt_stage_out(idx);
            if (!rt.connectDone && g_tport6004) { peer_fix_transport(g_tport6004); return 3; }
            peer_sign_send_check();
            if (rt.connectDone && peer_drain_pending()) return 4;
            return 0;
        }
        if (rt.connectDone && g_tport6004) peer_fix_transport(g_tport6004);
        peer_payload_diag();
        rt.tickCount = 0;
    }
    memset(rt.fakeGuid, 0, 16);
    memset(g_entryGuid, 0, 64);
    memcpy(g_id8, &g_myXuid, 8);
    g_pId8 = (DWORD)g_id8;
    { size_t n = strlen(peerName); if (n > 15) n = 15; memcpy(rt.fakeGuid, peerName, n); }
    { size_t n = strlen(g_myName); if (n > 15) n = 15; memcpy(g_entryGuid, g_myName, n); }
    rt_stage_out(idx);
    g_pEntryGuid = (DWORD)g_entryGuid;
    g_pZero8 = (DWORD)g_zero8buf;
    g_pTemplate = (DWORD)g_peerTemplate;
    memset(g_peerTemplate, 0, 0x30);
    DWORD *t = (DWORD *)g_peerTemplate;
    DWORD v = 0;
    t[0] = 7;
    t[1] = g_pEntryGuid;
    t[2] = g_pId8;
    t[3] = 0;
    if (diag_rd32((DWORD)(mgrB + 0xA18), &v)) t[4] = v;
    if (diag_rd32((DWORD)(mgrB + 0xA1C), &v)) t[5] = v;
    if (diag_rd32((DWORD)(mgrB + 0xA20), &v)) t[6] = v;
    t[7] = 0;
    if (diag_rd32((DWORD)(mgrB + 0xA14), &v)) t[8] = v;
    if (diag_rd32((DWORD)(mgrB + 0xA30), &v)) t[9] = v;
    t[10] = 0;
    t[11] = 0;
    return rt.created ? 2 : 1;
}
static void peer_after() {
    PeerRuntime &rt = g_rt[g_activePeerIdx];
    rt.fakeNodeInfo = g_fakeNodeInfo;
    rt.fakeSosPayload = g_fakeSosPayload;
    rt.fakeEntry = g_fakeEntry;
    InterlockedExchange(&rt.created, 1);
    InterlockedExchange(&g_peerCreated, 1);
    logf("PEER[%d] created NodeInfo=%08X SosPayload=%08X Entry=%08X SosDb=%08X (B2c-142)",
         g_activePeerIdx, g_fakeNodeInfo, g_fakeSosPayload, g_fakeEntry, g_pSosDb);
    DWORD q = 0, desc = 0, b = 0, ttl = 0, t4 = 0;
    if (g_fakeSosPayload) {
        diag_rd32(g_fakeSosPayload + 0x44, &q);
        diag_rd32(g_fakeSosPayload, &desc);
        logf("PEER[%d] SosPayload quota44=%d desc=%08X", g_activePeerIdx, (int)q, (unsigned)desc);
    }
    if (g_fakeEntry) {
        diag_rd32(g_fakeEntry + 0x89, &b);
        diag_rd32(g_fakeEntry + 0x84, &ttl);
        diag_rd32(g_fakeEntry + 4, &t4);
        logf("PEER[%d] Entry type04=%08X budget89=%02X ttl84bits=%08X", g_activePeerIdx, (unsigned)t4, b & 0xFF, (unsigned)ttl);
    }
}
static void peer_connect_after() {
    PeerRuntime &rt = g_rt[g_activePeerIdx];
    DWORD idx = g_connectIdx, t = g_tport6004;
    if ((int)idx < 0) { logf("CONNECT6004[%d] failed idx=%d tport=%08X", g_activePeerIdx, (int)idx, t); return; }
    DWORD beg = 0, end = 0, entry = 0;
    diag_rd32(t + 0xC, &beg);
    diag_rd32(t + 0x10, &end);
    if (beg) diag_rd32(beg + idx * 4, &entry);
    if (entry) {
        DWORD descA = 0;
        if (diag_rd32(entry + 8, &descA) && descA) {
            __try { *(DWORD *)(ULONG_PTR)(descA + 0x44) = 2; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        }
    }
    rt.connectIdx = idx;
    InterlockedExchange((volatile LONG *)&rt.connectEntry, (LONG)entry);
    InterlockedExchange(&rt.connectDone, 1);
    rt.connectedIp.s_addr = htonl(g_connectIpBE);
    rt.connectedPort = (WORD)(g_connectPortNet - 4);
    InterlockedExchange((volatile LONG *)&g_connectEntry, (LONG)entry);
    InterlockedExchange(&g_connectDone, 1);
    s_connectedIp = rt.connectedIp;
    s_connectedPort = rt.connectedPort;
    DWORD st = 0xFFFFFFFF;
    if (entry) diag_rd32(entry + 0x20, &st);
    DWORD fl = 0;
    diag_rd32(t + 0xB2, &fl);
    logf("CONNECT6004[%d] ok idx=%d tport=%08X entry=%08X entryState=%d flagsB2=%04X (B2c-142)",
         g_activePeerIdx, (int)idx, t, entry, (int)st, fl & 0xFFFF);
}
static void peer_drain_after() {
    g_rt[g_activePeerIdx].lastSentPkt = g_lastSentPkt;
    logf("DRAIN[%d] SendRaw result=%d type=%d wirelen=%d pkt=%08X tport=%08X",
         g_activePeerIdx, (int)g_drainResult, (int)g_drainType, (int)g_drainLen, g_drainPkt, g_tport6004);
    if (g_drainResult == 0 && g_drainNode && g_drainSentinel) {
        DWORD nxt = 0, prv = 0;
        if (diag_rd32(g_drainNode, &nxt) && diag_rd32(g_drainNode + 4, &prv)) {
            __try {
                if (prv) *(DWORD *)(ULONG_PTR)prv = nxt;
                if (nxt) *(DWORD *)(ULONG_PTR)(nxt + 4) = prv;
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
            static volatile LONG poplog = 0;
            LONG c = InterlockedIncrement(&poplog);
            if (g_drainType != 0 || c <= 25)
                logf("DRAIN-POP[%d] type=%d node=%08X next=%08X pkt=%08X", g_activePeerIdx, (int)g_drainType, g_drainNode, nxt, g_drainPkt);
        }
        g_drainNode = 0;
    }
}
static void peer_facade_after() {
    logf("FACADE result=%d vec=%08X elemPayloadDword=%08X", (int)g_facadeResult, g_pVec60, *(DWORD *)(g_vec60elem + 0x34));
}
static void peer_join_after() {
    DWORD h6c = 0, m14 = 0;
    if (g_mgrSingleton) {
        diag_rd32(g_mgrSingleton + 0x6C, &h6c);
        diag_rd32(g_mgrSingleton + 0x14, &m14);
    }
    logf("JOIN result=%d mgr=%08X mgr14=%08X mgr6C=%08X", (int)g_joinResult, g_mgrSingleton, (unsigned)m14, (unsigned)h6c);
}
static void peer_factory_after() {
    DWORD after = 0, h6c = 0;
    if (g_Pval) {
        diag_rd32(g_Pval + 0x18, &after);
        diag_rd32(g_Pval + 0x6C, &h6c);
    }
    logf("FACTORY result=%d P=%08X count18 before=%d after=%d handle6C=%08X", (int)g_factoryResult, g_Pval, (int)g_beforeCount, (int)after, (unsigned)h6c);
}
static void sos_inject_consume();  // B2c-25: defined below with injection queue
static void peer_sign_seed_check();  // B2c-33: defined above with sign helpers
static void peer_summon_request_check();  // B2c-45: defined below
__declspec(naked) static void peer_tick_hook() {
    __asm {
        pushad
        call sos_inject_consume
        call peer_sign_seed_check
        call peer_summon_request_check
        call peer_prepare
        test eax, eax
        je done
        cmp eax, 2
        je entryonly
        cmp eax, 3
        je connectonly
        cmp eax, 4
        je sendonly
        cmp eax, 5
        je facadeonly
        cmp eax, 6
        je joinonly
        cmp eax, 7
        je factoryonly
        push dword ptr [g_pCtx]
        push 4
        push 300h
        call dword ptr [g_fnAlloc]
        add esp, 12
        mov dword ptr [g_fakeNodeInfo], eax
        mov esi, eax
        push dword ptr [g_pFakeGuid]
        call dword ptr [g_fnNodeInfo]
        mov esi, eax
        mov ecx, dword ptr [g_pMgrB]
        mov eax, [ecx+2576]
        mov [esi+156], eax
        mov eax, [ecx+2584]
        mov [esi+160], eax
        mov eax, [ecx+2588]
        mov [esi+164], eax
        mov eax, [ecx+2592]
        mov [esi+168], eax
        mov ax, [ecx+2576]
        mov word ptr [esi+178], ax
        mov eax, [esi+24]
        mov ecx, [eax+4]
        push eax
        call dword ptr [g_fnInsert]
        mov esi, [g_fakeNodeInfo]
        mov eax, [esi+24]
        or byte ptr [eax+8], 1
        mov eax, [esi+32]
        mov dword ptr [g_fakeSosPayload], eax
        mov ecx, dword ptr [g_pSosDb]
        push eax
        call dword ptr [g_fnInsert]
        mov eax, [g_fakeSosPayload]
        or byte ptr [eax+8], 1
        mov dword ptr [eax+68], 3
entryonly:
        push dword ptr [g_pCtx]
        push 4
        push 90h
        call dword ptr [g_fnAlloc]
        add esp, 12
        mov dword ptr [g_fakeEntry], eax
        mov ebx, eax
        mov eax, ebx
        mov ecx, dword ptr [g_pTemplate]
        push 10
        push 41F00000h
        push 1
        push dword ptr [g_pEntryGuid]
        call dword ptr [g_fnEntry]
        push dword ptr [g_fakeEntry]
        push dword ptr [g_pSosDb]
        call dword ptr [g_fnInsertEntry]
        mov dword ptr [g_fakeEntry], eax
        call peer_after
        jmp done
connectonly:
        mov ecx, dword ptr [g_tport6004]
        mov eax, [ecx]
        push dword ptr [g_connectPortNet]
        push dword ptr [g_connectIpBE]
        call dword ptr [eax+8]
        mov dword ptr [g_connectIdx], eax
        call peer_connect_after
        jmp done
sendonly:
        mov ecx, dword ptr [g_tport6004]
        mov eax, [ecx]
        push dword ptr [g_pPeerSockaddr]
        push dword ptr [g_drainLen]
        push dword ptr [g_drainBuf]
        call dword ptr [eax+0xA8]
        mov dword ptr [g_drainResult], eax
        mov eax, dword ptr [g_drainPkt]
        mov dword ptr [g_lastSentPkt], eax
        call peer_drain_after
        jmp done
facadeonly:
        mov ecx, dword ptr [g_facadeThis]
        mov eax, [ecx]
        push 0
        push dword ptr [g_pVec60]
        call dword ptr [eax+0x34]
        mov dword ptr [g_facadeResult], eax
        call peer_facade_after
        jmp done
joinonly:
        mov ecx, dword ptr [g_mgrSingleton]
        push 0
        push 0
        push dword ptr [g_pJoinArg1]
        call dword ptr [g_fnJoinMethod]
        mov dword ptr [g_joinResult], eax
        call peer_join_after
        jmp done
factoryonly:
        mov ecx, dword ptr [g_Pval]
        push dword ptr [g_joinByte]
        push dword ptr [g_joinA4v]
        push dword ptr [g_joinA0v]
        call dword ptr [g_fnFactory]
        mov dword ptr [g_factoryResult], eax
        call peer_factory_after
done:
        popad
        jmp dword ptr [g_peerTramp]
    }
}
static void diagC14DF0_log(DWORD ediReg, DWORD a1) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD t4 = 0, b89 = 0, desc = 0;
    diag_rd32(a1 + 4, &t4);
    diag_rd32(a1 + 0x89, &b89);
    diag_rd32(ediReg, &desc);
    logf("DIAGC14DF0 #%d edi(payload)=%08X desc=%08X entry=%08X type04=%08X budget89=%02X",
         n, ediReg, (unsigned)desc, a1, (unsigned)t4, b89 & 0xFF);
}
__declspec(naked) static void diagC14DF0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x04]
        call diagC14DF0_log
        add esp, 8
        popad
        jmp dword ptr [g_c14dTramp]
    }
}
static void diagB29980_log(DWORD ecxReg, DWORD buf, DWORD len, DWORD to) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD desc = 0, sock = 0xFFFFFFFF, bdword = 0;
    diag_rd32(ecxReg, &desc);
    diag_rd32(ecxReg + 0x15C, &sock);
    diag_rd32(buf, &bdword);
    DWORD fam = 0, ipd = 0, portw = 0;
    if (to) {
        DWORD w = 0;
        diag_rd32(to, &w);
        fam = w & 0xFFFF;
        portw = (w >> 16) & 0xFFFF;
        diag_rd32(to + 4, &ipd);
    }
    logf("DIAGB29980 #%d chan=%08X desc=%08X sock=%08X len=%d buf=%08X bufDword=%08X to=%08X fam=%d ipDword=%08X portWord=%04X portNtohs=%u",
         n, ecxReg, (unsigned)desc, (unsigned)sock, (int)len, buf, (unsigned)bdword, to, (int)fam, (unsigned)ipd, (unsigned)portw, (unsigned)((portw << 8) | (portw >> 8)));
}
__declspec(naked) static void diagB29980_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diagB29980_log
        add esp, 16
        popad
        jmp dword ptr [g_b299Tramp]
    }
}
// B2c capture/diagnostics: T2 Bind (transport capture by port), T2 SendRaw,
// QoS facade entry, desc-tick Gate1 sample.
static BYTE *g_b2b820Tramp = NULL;
static BYTE *g_b2b3Tramp = NULL;
static BYTE *g_707bTramp = NULL;
static BYTE *g_fcd415Tramp = NULL;
static void diagB2B820_log(DWORD ecxReg, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n <= 60) logf("DIAGB2B820 #%d this=%08X ipArg=%08X portArg=%d", n, ecxReg, a1, (int)a2);
    if (a2 == 6004) g_tport6004 = ecxReg;
    else if (a2 == 10011) g_tport10011 = ecxReg;
}
__declspec(naked) static void diagB2B820_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x20]
        call diagB2B820_log
        add esp, 12
        popad
        jmp dword ptr [g_b2b820Tramp]
    }
}
static void diagB2B3F0_log(DWORD ecxReg, DWORD buf, DWORD len, DWORD to) {
    static int n = 0;
    n++;
    DWORD bdwordPre = 0;
    if (buf) diag_rd32(buf, &bdwordPre);
    int isType3pre = ((bdwordPre & 0xFF) == 0x58 && ((bdwordPre >> 8) & 0xFF) == 3) ? 1 : 0;  // B2c-127: never cap-filter a natural type3 send
    if (n > 300 && !isType3pre && (n % 100) != 0) return;
    DWORD desc = 0, sock = 0xFFFFFFFF, bdword = 0;
    diag_rd32(ecxReg, &desc);
    diag_rd32(ecxReg + 0x15C, &sock);
    diag_rd32(buf, &bdword);
    DWORD fam = 0, ipd = 0, portw = 0;
    if (to) {
        DWORD w = 0;
        diag_rd32(to, &w);
        fam = w & 0xFFFF;
        portw = (w >> 16) & 0xFFFF;
        diag_rd32(to + 4, &ipd);
    }
    logf("DIAGB2B3F0 #%d chan=%08X desc=%08X sock=%08X len=%d buf=%08X bufDword=%08X to=%08X fam=%d ipDword=%08X portWord=%04X portNtohs=%u",
         n, ecxReg, (unsigned)desc, (unsigned)sock, (int)len, buf, (unsigned)bdword, to, (int)fam, (unsigned)ipd, (unsigned)portw, (unsigned)((portw << 8) | (portw >> 8)));
    if (isType3pre && buf) {  // B2c-127: dump the natural session-info payload candidate
        DWORD x0 = 0, x1 = 0, x2 = 0, x3 = 0, x4 = 0, x5 = 0, x6 = 0;
        diag_rd32(buf + 4, &x0); diag_rd32(buf + 8, &x1); diag_rd32(buf + 12, &x2); diag_rd32(buf + 16, &x3);
        diag_rd32(buf + 20, &x4); diag_rd32(buf + 24, &x5); diag_rd32(buf + 28, &x6);
        logf("DIAGB2B3F0-T3 #%d len=%d +04=%08X +08=%08X +0C=%08X +10=%08X +14=%08X +18=%08X +1C=%08X tid=%lu",
             n, (int)len, (unsigned)x0, (unsigned)x1, (unsigned)x2, (unsigned)x3, (unsigned)x4, (unsigned)x5, (unsigned)x6, GetCurrentThreadId());
    }
}
__declspec(naked) static void diagB2B3F0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diagB2B3F0_log
        add esp, 16
        popad
        jmp dword ptr [g_b2b3Tramp]
    }
}
static void diag707B80_log(DWORD ecxReg, DWORD retaddr, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD tgt = 0, beg = 0, end = 0;
    int cnt = -1;
    diag_rd32(ecxReg + 0x1C, &tgt);
    if (a1) {
        diag_rd32(a1 + 4, &beg);
        diag_rd32(a1 + 8, &end);
        if (beg && end >= beg) cnt = (int)((end - beg) / 0x60);
    }
    logf("DIAG707B80 #%d facade=%08X ret=%08X target1C=%08X vec=%08X count=%d a2=%08X",
         n, ecxReg, retaddr, (unsigned)tgt, a1, cnt, a2);
}
__declspec(naked) static void diag707B80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag707B80_log
        add esp, 16
        popad
        jmp dword ptr [g_707bTramp]
    }
}
static void diagFCD415_log(DWORD ebxReg, DWORD cnt14, DWORD q70) {
    static int n = 0;
    n++;
    if (n > 120 && (n % 200) != 0) return;
    DWORD c6c = 0, c70 = 0, c74 = 0, l34 = 0, l48 = 0, c5c = 0;
    if (ebxReg) {
        diag_rd32(ebxReg + 0x6C, &c6c);
        diag_rd32(ebxReg + 0x70, &c70);
        diag_rd32(ebxReg + 0x74, &c74);
        diag_rd32(ebxReg + 0x44, &l34);
        diag_rd32(ebxReg + 0x58, &l48);
        diag_rd32(ebxReg + 0x5C, &c5c);
    }
    logf("DIAGFCD415 #%d desc=%08X cnt14=%d Q70=%d cap6C=%d Q74=%d L34size=%d L48size=%d cnt5C=%d",
         n, ebxReg, (int)cnt14, (int)q70, (int)c6c, (int)c74, (int)l34, (int)l48, (int)c5c);
}
__declspec(naked) static void diagFCD415_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x58]
        push dword ptr [esp + 0x38]
        push dword ptr [esp + 0x18]
        call diagFCD415_log
        add esp, 12
        popad
        jmp dword ptr [g_fcd415Tramp]
    }
}
// B2c2 queue/dispatcher/insert diagnostics.
static BYTE *g_7093Tramp = NULL;
static BYTE *g_7288Tramp = NULL;
static BYTE *g_c154Tramp = NULL;
static void diag7093_log(DWORD ecxReg, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD c3c = 0, c28 = 0;
    diag_rd32(ecxReg + 0x3C, &c3c);
    diag_rd32(ecxReg + 0x28, &c28);
    logf("DIAG7093B0 #%d queue=%08X ret=%08X cnt3C=%d en28=%08X", n, ecxReg, retaddr, (int)c3c, (unsigned)c28);
}
__declspec(naked) static void diag7093_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag7093_log
        add esp, 8
        popad
        jmp dword ptr [g_7093Tramp]
    }
}
static void diag7288_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD e0 = 0, t8 = 0, b5w = 0;
    diag_rd32(ecxReg, &e0);
    diag_rd32(ecxReg + 8, &t8);
    diag_rd32(ecxReg + 5, &b5w);
    logf("DIAG7288E0 #%d task=%08X enum0=%08X byte5=%u target8=%08X", n, ecxReg, (unsigned)e0, b5w & 0xFF, (unsigned)t8);
}
__declspec(naked) static void diag7288_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag7288_log
        add esp, 4
        popad
        jmp dword ptr [g_7288Tramp]
    }
}
static void diagC15400_log(DWORD ecxReg, DWORD a1Db, DWORD a2Entry) {
    static int n = 0;
    n++;
    DWORD t4 = 0, px = 0, py = 0, pz = 0, b89 = 0;
    DWORD pr18 = 0, pr1C = 0, ar20 = 0, b88 = 0, b8B = 0, ttl = 0, bl0 = 0, bl1 = 0, bl2 = 0, bl3 = 0;
    if (a2Entry) {
        diag_rd32(a2Entry + 4, &t4);
        diag_rd32(a2Entry + 0x24, &px);
        diag_rd32(a2Entry + 0x28, &py);
        diag_rd32(a2Entry + 0x2C, &pz);
        diag_rd32(a2Entry + 0x89, &b89);
        diag_rd32(a2Entry + 0x18, &pr18);
        diag_rd32(a2Entry + 0x1C, &pr1C);
        diag_rd32(a2Entry + 0x20, &ar20);
        diag_rd32(a2Entry + 0x88, &b88);
        diag_rd32(a2Entry + 0x8B, &b8B);
        diag_rd32(a2Entry + 0x84, &ttl);
        diag_rd32(a2Entry + 0x44, &bl0);
        diag_rd32(a2Entry + 0x48, &bl1);
        diag_rd32(a2Entry + 0x4C, &bl2);
        diag_rd32(a2Entry + 0x50, &bl3);
    }
    if (a2Entry && t4 == 0) {  // B2c-29: capture real placed-sign entry (own guid, type0)
        DWORD g0 = 0, g1 = 0, g2 = 0, g3 = 0;
        diag_rd32(a2Entry + 8, &g0);
        diag_rd32(a2Entry + 0xC, &g1);
        diag_rd32(a2Entry + 0x10, &g2);
        diag_rd32(a2Entry + 0x14, &g3);
        if (g0 == *(DWORD *)(g_entryGuid + 0) && g1 == *(DWORD *)(g_entryGuid + 4) && g2 == *(DWORD *)(g_entryGuid + 8) && g3 == *(DWORD *)(g_entryGuid + 12)
            && (pr18 != g_capPair0 || pr1C != g_capPair1)) {
            __try { memcpy(g_capBlob28, (void *)(ULONG_PTR)(a2Entry + 0x44), 28); } __except (EXCEPTION_EXECUTE_HANDLER) {}
            g_capEntry = a2Entry;  // B2c-135: live own entry for direct C14DF0 type0 broadcast
            g_capPair0 = pr18;
            g_capPair1 = pr1C;
            g_capPosX = px;
            g_capPosY = py;
            g_capPosZ = pz;
            diag_rd32(a2Entry + 0x30, &g_capAng);
            memset(g_capEntryStruct, 0, sizeof(g_capEntryStruct));
            g_capEntryStruct[6] = pr18;
            g_capEntryStruct[7] = pr1C;
            InterlockedExchange(&g_signPending, 1);
            static volatile LONG caplog = 0;
            if (InterlockedIncrement(&caplog) <= 10)
                logf("SIGN-CAPTURE entry=%08X pair=%08X/%08X blob=%08X/%08X/%08X/%08X area20=%08X posBits=%08X/%08X/%08X", a2Entry, pr18, pr1C, bl0, bl1, bl2, bl3, ar20, (unsigned)px, (unsigned)py, (unsigned)pz);
        } else if (g0 != *(DWORD *)(g_entryGuid + 0) || g1 != *(DWORD *)(g_entryGuid + 4) || g2 != *(DWORD *)(g_entryGuid + 8) || g3 != *(DWORD *)(g_entryGuid + 12)) {
            int si = sign_track_find_or_alloc(pr18, pr1C);
            if (!g_signs[si].entry || !sos_entry_is_live(g_signs[si].entry, pr18, pr1C)) {
                g_signs[si].entry = a2Entry;
                g_signs[si].lastSeenTick = GetTickCount();
            }
            if (!(g_ackPending && g_ackPair0 == pr18 && g_ackPair1 == pr1C && sos_entry_is_live(g_ackEntry, pr18, pr1C))) {
                g_ackEntry = a2Entry;
                g_ackPair0 = pr18;
                g_ackPair1 = pr1C;
                InterlockedExchange(&g_ackPending, 1);
                static volatile LONG triglog = 0;
                if (InterlockedIncrement(&triglog) <= 15)
                    logf("SIGN-TRIG slot=%d entry=%08X pair=%08X/%08X (peer type0 insert, B2c-142)", si, a2Entry, pr18, pr1C);
            }
        }
    }
    if (!g_verboseLog) return;
    int interesting = (t4 != 7);
    if (!interesting && n > 300 && (n % 100) != 0) return;
    logf("DIAGC15400 #%d db=%08X entry=%08X type04=%08X posBits=%08X/%08X/%08X budget89=%02X pair=%08X/%08X area20=%08X ttl84=%08X b88=%02X b8B=%02X blob44=%08X/%08X/%08X/%08X",
         n, a1Db, a2Entry, (unsigned)t4, (unsigned)px, (unsigned)py, (unsigned)pz, b89 & 0xFF,
         pr18, pr1C, ar20, ttl, b88 & 0xFF, b8B & 0xFF, bl0, bl1, bl2, bl3);
    if ((interesting || n <= 60) && a2Entry) dump16("DIAGC15400 entry+8guid", a2Entry + 8);
}
__declspec(naked) static void diagC15400_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x20]
        call diagC15400_log
        add esp, 12
        popad
        jmp dword ptr [g_c154Tramp]
    }
}
// B2c-3: facade enum21/22, JoinRemote factory + join-method diagnostics.
static BYTE *g_707cTramp = NULL;
static BYTE *g_707caTramp = NULL;
static BYTE *g_7447Tramp = NULL;
static BYTE *g_72a4Tramp = NULL;
static void diag707C10_log(DWORD ecxReg, DWORD retaddr, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD tgt = 0, beg = 0, end = 0;
    diag_rd32(ecxReg + 0x1C, &tgt);
    if (a1) { diag_rd32(a1 + 4, &beg); diag_rd32(a1 + 8, &end); }
    logf("DIAG707C10 #%d facade=%08X ret=%08X target1C=%08X vec=%08X beg=%08X end=%08X a2=%08X",
         n, ecxReg, retaddr, (unsigned)tgt, a1, (unsigned)beg, (unsigned)end, a2);
}
__declspec(naked) static void diag707C10_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag707C10_log
        add esp, 16
        popad
        jmp dword ptr [g_707cTramp]
    }
}
static void diag707CA0_log(DWORD ecxReg, DWORD retaddr, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD tgt = 0, beg = 0, end = 0;
    diag_rd32(ecxReg + 0x1C, &tgt);
    if (a1) { diag_rd32(a1 + 4, &beg); diag_rd32(a1 + 8, &end); }
    logf("DIAG707CA0 #%d facade=%08X ret=%08X target1C=%08X vec=%08X beg=%08X end=%08X a2=%08X",
         n, ecxReg, retaddr, (unsigned)tgt, a1, (unsigned)beg, (unsigned)end, a2);
}
__declspec(naked) static void diag707CA0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag707CA0_log
        add esp, 16
        popad
        jmp dword ptr [g_707caTramp]
    }
}
static void diag7447_log(DWORD ecxReg, DWORD retaddr, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    logf("DIAG7447D0 #%d mgr=%08X ret=%08X arg1=%08X arg2=%08X arg3=%08X", n, ecxReg, retaddr, a1, a2, a3);
    if (n <= 60) {
        if (a1) dump16("DIAG7447D0 arg1", a1);
        if (a2) dump16("DIAG7447D0 arg2", a2);
    }
}
__declspec(naked) static void diag7447_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x28]
        call diag7447_log
        add esp, 20
        popad
        jmp dword ptr [g_7447Tramp]
    }
}
static void diag72A410_log(DWORD ecxReg, DWORD retaddr, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    logf("DIAG72A410 #%d mgr=%08X ret=%08X arg1=%08X arg2=%08X arg3=%08X", n, ecxReg, retaddr, a1, a2, a3);
    // B2c-131: a1/a2 are 64-bit XUID, not pointers
}
__declspec(naked) static void diag72A410_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x28]
        call diag72A410_log
        add esp, 20
        popad
        jmp dword ptr [g_72a4Tramp]
    }
}
// B2c-126: session state-machine entry diagnostics (ret-address on every branch).
static BYTE *g_72051Tramp = NULL;
static void diag720510_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF, bbc = 0xFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
        diag_rd32(sess + 0xBC, &bbc);
    }
    logf("DIAG720510 #%d sess=%08X ret=%08X f88=%d bBE=%02X bBC=%02X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, bbc & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag720510_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag720510_log
        add esp, 8
        popad
        jmp dword ptr [g_72051Tramp]
    }
}
static BYTE *g_72027Tramp = NULL;
static void diag720270_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF, connMode = 0xFFFFFFFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
        DWORD L = 0, node = 0, conn = 0;
        if (diag_rd32(sess + 0x14, &L) && L && diag_rd32(L, &node) && node && diag_rd32(node + 8, &conn) && conn)
            diag_rd32(conn + 0x1C, &connMode);
    }
    logf("DIAG720270 #%d sess=%08X ret=%08X f88=%d bBE=%02X connMode=%X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, (unsigned)connMode, GetCurrentThreadId());
}
__declspec(naked) static void diag720270_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag720270_log
        add esp, 8
        popad
        jmp dword ptr [g_72027Tramp]
    }
}
static BYTE *g_71feeTramp = NULL;
static void diag71FEE0_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
    }
    logf("DIAG71FEE0 #%d sess=%08X ret=%08X f88=%d bBE=%02X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71FEE0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag71FEE0_log
        add esp, 8
        popad
        jmp dword ptr [g_71feeTramp]
    }
}
static BYTE *g_71e93Tramp = NULL;
static void diag71E930_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
    }
    logf("DIAG71E930 #%d sess=%08X ret=%08X f88=%d bBE=%02X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71E930_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag71E930_log
        add esp, 8
        popad
        jmp dword ptr [g_71e93Tramp]
    }
}
static BYTE *g_71e91Tramp = NULL;
static void diag71E910_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
    }
    logf("DIAG71E910 #%d sess=%08X ret=%08X f88=%d bBE=%02X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71E910_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag71E910_log
        add esp, 8
        popad
        jmp dword ptr [g_71e91Tramp]
    }
}
static BYTE *g_71e9bTramp = NULL;
static void diag71E9B0_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
    }
    logf("DIAG71E9B0 #%d sess=%08X ret=%08X f88=%d bBE=%02X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71E9B0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag71E9B0_log
        add esp, 8
        popad
        jmp dword ptr [g_71e9bTramp]
    }
}
static BYTE *g_71ea3Tramp = NULL;
static void diag71EA30_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
    }
    logf("DIAG71EA30 #%d sess=%08X ret=%08X f88=%d bBE=%02X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71EA30_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag71EA30_log
        add esp, 8
        popad
        jmp dword ptr [g_71ea3Tramp]
    }
}
static BYTE *g_72cd0Tramp = NULL;
static void diag72CD00_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF, dl40 = 0, dl44 = 0, ctx10 = 0, ctx14 = 0;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
        diag_rd32(sess + 0x40, &dl40);
        diag_rd32(sess + 0x44, &dl44);
        DWORD L = 0, node = 0, ctx = 0;
        if (diag_rd32(sess + 0x14, &L) && L && diag_rd32(L, &node) && node && diag_rd32(node + 8, &ctx) && ctx) {
            diag_rd32(ctx + 0x10, &ctx10);
            diag_rd32(ctx + 0x14, &ctx14);
        }
    }
    logf("DIAG72CD00 #%d sess=%08X ret=%08X f88=%d bBE=%02X dl=%08X:%08X ctx=%08X:%08X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, dl40, dl44, ctx10, ctx14, GetCurrentThreadId());
}
__declspec(naked) static void diag72CD00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag72CD00_log
        add esp, 8
        popad
        jmp dword ptr [g_72cd0Tramp]
    }
}
// B2c-126: session wrapper leave/join-method diagnostics (72A470 LeaveLocal / 72A450 LeaveRemote / 72A430 JoinLocal).
static BYTE *g_72a47Tramp = NULL;
static void diag72A470_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD f294 = 0, f88 = 0xFFFFFFFF;
    if (sess) {
        diag_rd32(sess + 0x294, &f294);
        diag_rd32(sess + 0x88, &f88);
    }
    logf("DIAG72A470 #%d sess=%08X ret=%08X f294=%08X f88=%d tid=%lu", n, sess, retaddr, (unsigned)f294, (int)f88, GetCurrentThreadId());
}
__declspec(naked) static void diag72A470_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag72A470_log
        add esp, 8
        popad
        jmp dword ptr [g_72a47Tramp]
    }
}
static BYTE *g_72a45Tramp = NULL;
static void diag72A450_log(DWORD sess, DWORD retaddr, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD f294 = 0, f88 = 0xFFFFFFFF;
    if (sess) {
        diag_rd32(sess + 0x294, &f294);
        diag_rd32(sess + 0x88, &f88);
    }
    logf("DIAG72A450 #%d sess=%08X ret=%08X a1=%08X a2=%08X f294=%08X f88=%d tid=%lu", n, sess, retaddr, a1, a2, (unsigned)f294, (int)f88, GetCurrentThreadId());
}
__declspec(naked) static void diag72A450_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag72A450_log
        add esp, 16
        popad
        jmp dword ptr [g_72a45Tramp]
    }
}
static BYTE *g_72a43Tramp = NULL;
static void diag72A430_log(DWORD sess, DWORD retaddr, DWORD a1) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD f294 = 0, f88 = 0xFFFFFFFF;
    if (sess) {
        diag_rd32(sess + 0x294, &f294);
        diag_rd32(sess + 0x88, &f88);
    }
    logf("DIAG72A430 #%d sess=%08X ret=%08X a1=%08X f294=%08X f88=%d tid=%lu", n, sess, retaddr, a1, (unsigned)f294, (int)f88, GetCurrentThreadId());
}
__declspec(naked) static void diag72A430_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diag72A430_log
        add esp, 12
        popad
        jmp dword ptr [g_72a43Tramp]
    }
}
// B2c-129: read-only conn + leaf + XNADDR(6FE860) state dumper (no game locks taken).
static void diag129_log_conn(const char *tag, int n, DWORD conn, DWORD retAddr, DWORD extraVal, const char *extraLabel) {
    DWORD t40 = 0, t44 = 0, c50 = 0xFFFFFFFF, sess = 0, w58 = 0, in58 = 0, xn28 = 0xFF;
    int fn6fe = 0;
    DWORD c80 = 0, b84_87 = 0, a0 = 0, a4 = 0, a8 = 0, ac = 0, b0 = 0xFFFFFFFF, b4 = 0xFFFFFFFF;
    DWORD c84 = 0xFF, c85 = 0xFF, c86 = 0xFF, c87 = 0xFF;
    DWORD L14 = 0, node = 0, leaf = 0, lh8 = 0, dl10 = 0, dl14 = 0, l1c = 0, l20 = 0xFF, l40 = 0, lcb = 0xFF;
    DWORD sf88 = 0xFFFFFFFF, sbe = 0xFF, sbc = 0xFF, sf2e0 = 0, s10c = 0, s110 = 0;
    if (conn > 0x10000 && conn < 0x7FFF0000) {
        diag_rd32(conn + 0x40, &t40);
        diag_rd32(conn + 0x44, &t44);
        diag_rd32(conn + 0x50, &c50);
        diag_rd32(conn + 0x54, &sess);
        w58 = conn + 0x58;
        diag_rd32(w58, &in58);
        if (in58 > 0x10000 && in58 < 0x7FFF0000) {
            DWORD v28 = 0;
            if (diag_rd32(in58 + 0x28, &v28)) xn28 = v28 & 0xFF;
        }
        fn6fe = (in58 != 0 && xn28 != 0xFF && xn28 != 0) ? 1 : 0;
        diag_rd32(conn + 0x80, &c80);
        if (diag_rd32(conn + 0x84, &b84_87)) {
            c84 = b84_87 & 0xFF;
            c85 = (b84_87 >> 8) & 0xFF;
            c86 = (b84_87 >> 16) & 0xFF;
            c87 = (b84_87 >> 24) & 0xFF;
        }
        diag_rd32(conn + 0xA0, &a0);
        diag_rd32(conn + 0xA4, &a4);
        diag_rd32(conn + 0xA8, &a8);
        diag_rd32(conn + 0xAC, &ac);
        diag_rd32(conn + 0xB0, &b0);
        diag_rd32(conn + 0xB4, &b4);
        if (diag_rd32(conn + 0x14, &L14) && L14 && diag_rd32(L14, &node) && node) {
            diag_rd32(node + 8, &leaf);
        }
        if (leaf > 0x10000 && leaf < 0x7FFF0000) {
            diag_rd32(leaf + 0x08, &lh8);
            diag_rd32(leaf + 0x10, &dl10);
            diag_rd32(leaf + 0x14, &dl14);
            diag_rd32(leaf + 0x1C, &l1c);
            DWORD v20 = 0, vc8 = 0;
            if (diag_rd32(leaf + 0x20, &v20)) l20 = v20 & 0xFF;
            diag_rd32(leaf + 0x40, &l40);
            if (diag_rd32(leaf + 0xC8, &vc8)) lcb = (vc8 >> 24) & 0xFF;
        }
        if (sess > 0x10000 && sess < 0x7FFF0000) {
            diag_rd32(sess + 0x88, &sf88);
            DWORD vbe = 0, vbc = 0;
            if (diag_rd32(sess + 0xBE, &vbe)) sbe = vbe & 0xFF;
            if (diag_rd32(sess + 0xBC, &vbc)) sbc = vbc & 0xFF;
            diag_rd32(sess + 0x2E0, &sf2e0);
            diag_rd32(sess + 0x10C, &s10c);
            diag_rd32(sess + 0x110, &s110);
        }
    }
    logf("%s #%d conn=%08X ret=%08X %s=%08X sess=%08X(f88=%d,BE=%02X,BC=%02X,2E0=%X,10C=%X,110=%X) "
         "c50=%d w58=%08X(in=%08X,xn28=%02X,6FE=%d) c80=%08X c84_87=%02X/%02X/%02X/%02X "
         "a0=%08X a4=%08X a8=%08X ac=%08X b0=%d b4=%d now=%08X:%08X "
         "leaf=%08X(h8=%08X,1C=%X,20=%02X,40=%08X,CB=%02X,dl=%08X:%08X) tid=%lu",
         tag, n, conn, retAddr, extraLabel ? extraLabel : "arg", (unsigned)extraVal,
         sess, (int)sf88, sbe, sbc, (unsigned)sf2e0, (unsigned)s10c, (unsigned)s110,
         (int)c50, w58, in58, xn28, fn6fe, (unsigned)c80, c84, c85, c86, c87,
         (unsigned)a0, (unsigned)a4, (unsigned)a8, (unsigned)ac, (int)b0, (int)b4, (unsigned)t44, (unsigned)t40,
         leaf, (unsigned)lh8, (unsigned)l1c, l20, (unsigned)l40, lcb, (unsigned)dl14, (unsigned)dl10,
         GetCurrentThreadId());
}
// B2c-126: game session-manager wrappers (745A50 leave-session / 745A10 cancel / 745980 start-join / 745B50 tick).
static BYTE *g_745a5Tramp = NULL;
static void diag745A50_pre(DWORD obj, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG745A50", n, obj, retaddr, 0, "pre");
}
static void diag745A50_post(DWORD obj, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    DWORD sess = 0, bbe = 0xFF, in58 = 0, v28 = 0, ac = 0, L14 = 0, node = 0, leaf = 0, h8 = 0;
    int fn6fe = 0;
    if (obj > 0x10000 && obj < 0x7FFF0000) {
        diag_rd32(obj + 0x54, &sess);
        if (sess > 0x10000 && sess < 0x7FFF0000) diag_rd32(sess + 0xBE, &bbe);
        if (diag_rd32(obj + 0x58, &in58) && in58 > 0x10000 && in58 < 0x7FFF0000 && diag_rd32(in58 + 0x28, &v28))
            fn6fe = ((v28 & 0xFF) != 0) ? 1 : 0;
        diag_rd32(obj + 0xAC, &ac);
        if (diag_rd32(obj + 0x14, &L14) && L14 && diag_rd32(L14, &node) && node && diag_rd32(node + 8, &leaf) && leaf > 0x10000 && leaf < 0x7FFF0000)
            diag_rd32(leaf + 8, &h8);
    }
    const char *br = ((bbe & 0xFF) != 0) ? "BE_745820" : (fn6fe ? "6FE1_72A470" : "6FE0_72A450");
    logf("DIAG745A50-POST #%d conn=%08X ret=%08X branch=%s 6FE=%d ac=%08X nextH=%08X tid=%lu",
         n, obj, retaddr, br, fn6fe, (unsigned)ac, (unsigned)h8, GetCurrentThreadId());
}
__declspec(naked) static void diag745A50_hook() {
    __asm {
        push ecx
        push dword ptr [esp + 4]
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x28]
        call diag745A50_pre
        add esp, 8
        popad
        mov ecx, dword ptr [esp + 4]
        call dword ptr [g_745a5Tramp]
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x28]
        call diag745A50_post
        add esp, 8
        popad
        lea esp, [esp + 8]
        ret
    }
}
static BYTE *g_745a1Tramp = NULL;
static void diag745A10_log(DWORD obj, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG745A10", n, obj, retaddr, 0, "arg");
}
__declspec(naked) static void diag745A10_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag745A10_log
        add esp, 8
        popad
        jmp dword ptr [g_745a1Tramp]
    }
}
static BYTE *g_74598Tramp = NULL;
static void diag745980_log(DWORD obj, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG745980", n, obj, retaddr, 0, "arg");
}
__declspec(naked) static void diag745980_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag745980_log
        add esp, 8
        popad
        jmp dword ptr [g_74598Tramp]
    }
}
static BYTE *g_745b5Tramp = NULL;
static void diag745B50_log(DWORD obj, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG745B50", n, obj, retaddr, 0, "arg");
}
__declspec(naked) static void diag745B50_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag745B50_log
        add esp, 8
        popad
        jmp dword ptr [g_745b5Tramp]
    }
}
// B2c-126: wrapper-object executors (7458A0 allocs + attach; 732E00 connobj; 72E9D0 accept/session-complete).
static BYTE *g_7458aTramp = NULL;
static void diag7458A0_log(DWORD obj, DWORD retaddr, DWORD parent, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD sess = 0;
    if (obj) diag_rd32(obj + 0x54, &sess);
    logf("DIAG7458A0 #%d obj=%08X ret=%08X parent=%08X a2=%08X sess=%08X tid=%lu", n, obj, retaddr, parent, a2, sess, GetCurrentThreadId());
}
__declspec(naked) static void diag7458A0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag7458A0_log
        add esp, 16
        popad
        jmp dword ptr [g_7458aTramp]
    }
}
static BYTE *g_72e9dTramp = NULL;
static void diag72E9D0_log(DWORD sess, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF, f2e4 = 0;
    if (sess) {
        diag_rd32(sess + 0x88, &f88);
        diag_rd32(sess + 0xBE, &bbe);
        diag_rd32(sess + 0x2E4, &f2e4);
    }
    logf("DIAG72E9D0 #%d sess=%08X ret=%08X f88=%d bBE=%02X f2E4=%08X tid=%lu", n, sess, retaddr, (int)f88, bbe & 0xFF, (unsigned)f2e4, GetCurrentThreadId());
}
__declspec(naked) static void diag72E9D0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag72E9D0_log
        add esp, 8
        popad
        jmp dword ptr [g_72e9dTramp]
    }
}
// B2c-5 inbound dispatch diagnostic (0xB26CF0).
static BYTE *g_b26cTramp = NULL;
static void sos_inject_queue(DWORD type, DWORD buf, DWORD len, int peerIdx);  // fwd (defined below)
static void diagB26CF0_log(DWORD ecxReg, DWORD fromAddr, DWORD buf, DWORD len) {
    static int n = 0;
    n++;
    if (buf && len >= 16 && len <= 0x1004) {  // B2c-47/142: queue wire packets tagged by sender peerIdx
        DWORD fdw0 = 0;
        diag_rd32(buf, &fdw0);
        DWORD hdrLen = (fdw0 >> 16) & 0xFFFF;
        if ((fdw0 & 0xFF) == 'X' && ((fdw0 >> 8) & 0xFF) <= 3 && hdrLen == len - 4 && hdrLen >= 12) {
            int peerIdx = -1;
            if (fromAddr) {
                DWORD ipd = 0;
                if (diag_rd32(fromAddr + 4, &ipd) && ipd) {
                    IN_ADDR fa; fa.s_addr = ipd;
                    peerIdx = rt_find_peer_by_ip(fa);
                }
            }
            sos_inject_queue((fdw0 >> 8) & 0xFF, buf + 4, hdrLen, peerIdx);
        }
    }
    if (!g_verboseLog) return;
    if (n > 300 && (n % 100) != 0) return;
    DWORD fam = 0, ipd = 0, portw = 0, fdw = 0;
    if (fromAddr) {
        DWORD w = 0;
        diag_rd32(fromAddr, &w);
        fam = w & 0xFFFF;
        portw = (w >> 16) & 0xFFFF;
        diag_rd32(fromAddr + 4, &ipd);
    }
    diag_rd32(buf, &fdw);
    DWORD fA0 = 0, fA4 = 0, fC0 = 0;
    diag_rd32(ecxReg + 0xA0, &fA0);
    diag_rd32(ecxReg + 0xA4, &fA4);
    diag_rd32(ecxReg + 0xC0, &fC0);
    logf("DIAGB26CF0 #%d chan=%08X from=%08X fam=%d ipDword=%08X portWord=%04X len=%d buf=%08X first=%08X A0=%08X A4=%08X C0=%08X",
         n, ecxReg, fromAddr, (int)fam, (unsigned)ipd, (unsigned)portw, (int)len, buf, (unsigned)fdw, (unsigned)fA0, (unsigned)fA4, (unsigned)fC0);
}
__declspec(naked) static void diagB26CF0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diagB26CF0_log
        add esp, 16
        popad
        jmp dword ptr [g_b26cTramp]
    }
}
// B2c-6: known-channel delivery (0xB25580 slot+0x88).
static BYTE *g_b2558Tramp = NULL;
// B2c-18: direct SosDb inbound injection. Raw 124-byte peer packets arrive
// here (transport drops them at the F5/02 magic check), so feed a copy to the
// game's own packet handler 0xC16840 (regcall: eax=packet{+4 type0,+8 buf},
// edi=FrpgNetDb, plain ret). g_pSosDb == FrpgNetDb (verified vs C15400 db).
// B2c-25: recv thread only QUEUES packets; the SosDb tick thread (C15610
// hook) consumes them via the real dispatch 0xC16890, serializing all db+24
// list mutations with the game's own tick (fixes cross-thread race -> the
// bad_alloc abort) and routing types 0/1/2 exactly like the game does.
static BYTE g_injQueue[32][0x1000];
static DWORD g_injQLen[32];
static BYTE g_injQType[32];
static int  g_injQPeer[32];
static volatile LONG g_injQHead = 0, g_injQTail = 0;
static DWORD g_injectPkt[3];
static BYTE g_injectBuf[0x1000];
static void sos_inject_queue(DWORD type, DWORD buf, DWORD len, int peerIdx) {
    if (len > 0x1000) len = 0x1000;
    LONG h = g_injQHead;
    LONG t = InterlockedCompareExchange(&g_injQTail, g_injQTail, 0);
    if (h - t >= 32) {
        static volatile LONG qlog = 0;
        if (InterlockedIncrement(&qlog) <= 5) logf("SOS-INJECT-Q drop type=%d len=%d (full)", (int)type, (int)len);
        return;
    }
    int slot = (int)(h & 31);
    __try {
        memcpy(g_injQueue[slot], (void *)(ULONG_PTR)buf, len);
    } __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    memset(g_injQueue[slot] + len, 0, 0x1000 - len);
    g_injQLen[slot] = len;
    g_injQType[slot] = (BYTE)type;
    g_injQPeer[slot] = peerIdx;
    InterlockedExchange(&g_injQHead, h + 1);
}
// Dispatch replica: ecx=db, edi=payload(arg1), stack arg1=payload, arg2=packet;
// C16890 ret 8 cleans both stack args. Args: pkt, payload, db.
__declspec(naked) static DWORD sos_dispatch_call(DWORD pkt, DWORD payload, DWORD db) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x1C]
        mov edi, dword ptr [esp + 0x18]
        push dword ptr [esp + 0x14]
        push dword ptr [esp + 0x1C]
        mov eax, 0x00C16890
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
static void sos_inject_consume() {
    for (;;) {
        LONG t = InterlockedCompareExchange(&g_injQTail, g_injQTail, 0);
        LONG h = InterlockedCompareExchange(&g_injQHead, g_injQHead, 0);
        if (t >= h) break;
        int qslot = (int)(t & 31);
        DWORD len = g_injQLen[qslot];
        DWORD type = g_injQType[qslot];
        int pIdx = g_injQPeer[qslot];
        DWORD targetPayload = (pIdx >= 0 && pIdx < MAX_PEERS && g_rt[pIdx].fakeSosPayload) ? g_rt[pIdx].fakeSosPayload : g_fakeSosPayload;
        if (!g_pSosDb || !targetPayload) {
            InterlockedExchange(&g_injQTail, t + 1);
            continue;
        }
        memcpy(g_injectBuf, g_injQueue[qslot], len);
        if (type == 3) {  // B2c-58: session-connect packet (XSESSION_INFO 0x3C) — log only for now
            DWORD k0 = 0, k1 = 0, ina = 0, port = 0, key0 = 0, key1 = 0;
            if (len >= 0x3C) {
                diag_rd32((DWORD)g_injectBuf, &k0);
                diag_rd32((DWORD)g_injectBuf + 4, &k1);
                diag_rd32((DWORD)g_injectBuf + 0x10, &ina);
                diag_rd32((DWORD)g_injectBuf + 0x14, &port);
                diag_rd32((DWORD)g_injectBuf + 0x18, &key0);
                diag_rd32((DWORD)g_injectBuf + 0x1C, &key1);
            }
            logf("SESSCONN recv type3 len=%d kid0=%08X kid1=%08X ina=%08X portWord=%08X key=%08X/%08X tid=%lu", (int)len, k0, k1, ina, port, key0, key1, GetCurrentThreadId());
            // B2c-127: B2c-62 host-skip REMOVED — a natural type3 must now be accepted on either side (once, via g_sessAccepted below).
            if (InterlockedCompareExchange(&g_sessAccepted, 1, 0) == 0) {  // B2c-60: accept once via 703B80(holder, emptyVec, emptyVec)
                DWORD gmgrA = *(DWORD *)0x13DFE4C;
                if (gmgrA) {
                    DWORD hf4 = 0;  // B2c-61: restore holder+4 if session manager consumed it after placer enqueue
                    diag_rd32(gmgrA + 4 + 4, &hf4);
                    if (!hf4 && g_placerBObj) {
                        __try { *(DWORD *)(ULONG_PTR)(gmgrA + 8) = g_placerBObj; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                        logf("SESSCONN accept restore holder+4=0 -> %08X", g_placerBObj);
                    }
                                        DWORD r = d551f0_call(gmgrA);  // B2c-119: faithful natural accept (703B80 inside with real params)
                    DWORD m94a = 0xFFFFFFFF;
                    diag_rd32(gmgrA + 0x94, &m94a);
                    logf("SESSCONN accept D551F0 gmgr=%08X ret=%02X gmgr94=%d tid=%lu", gmgrA, r & 0xFF, (int)(m94a & 0xFF), GetCurrentThreadId());
                    if ((r & 0xFF) && (m94a & 0xFF) != 4) {
                        __try { *(DWORD *)(ULONG_PTR)(gmgrA + 0x94) = 4; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                        logf("SESSCONN accept mode4 fixup gmgr+0x94=4 (was %d)", (int)(m94a & 0xFF));
                    }
                } else logf("SESSCONN accept SKIP gmgr null");
            }
            InterlockedExchange(&g_injQTail, t + 1);
            continue;
        }
        g_injectPkt[0] = 0;
        g_injectPkt[1] = type | (len << 16);  // +4 type byte, +6 len word
        g_injectPkt[2] = (DWORD)g_injectBuf;
        DWORD r = sos_dispatch_call((DWORD)g_injectPkt, targetPayload, g_pSosDb);
        InterlockedExchange(&g_injQTail, t + 1);
        if (r) {
            if (pIdx >= 0 && pIdx < MAX_PEERS) InterlockedExchange(&g_rt[pIdx].injectSeen, 1);
            InterlockedExchange(&g_injectSeen, 1);
        }
        static volatile LONG injlog = 0;
        LONG c = InterlockedIncrement(&injlog);
        if (type != 0 || c <= 25)
            logf("SOS-INJECT peer=%d type=%d len=%d payload=%08X db=%08X result=%08X", pIdx, (int)type, (int)len, targetPayload, g_pSosDb, r);
        if (type == 1) {  // B2c-46: placer blob-tick prep + gate snapshot on type-1 arrival
            if (len > 64) {  // B2c-128: dump the received sign packet (len227) to locate the embedded 0x3C XSESSION_INFO
                static volatile LONG hx128a = 0;
                if (InterlockedIncrement(&hx128a) <= 4) diag_hexdump("INJ-T1-PKT", (DWORD)g_injectBuf, len);
            }
            DWORD netmgr2 = *(DWORD *)0x13DFDB0, mgrReq2 = 0, chrMgr = *(DWORD *)0x13DFC64, chrObj = 0, chr284 = 0xFFFFFFFF;
            DWORD gmgr2 = *(DWORD *)0x13DFE4C, gm94b = 0xFFFFFFFF;
            BYTE b160 = 0xFF;
            if (netmgr2) diag_rd32(netmgr2 + 0x10, &mgrReq2);
            if (mgrReq2) {
                DWORD v160 = 0;
                if (diag_rd32(mgrReq2 + 0x160, &v160)) b160 = (BYTE)(v160 & 0xFF);
                if (b160 == 0) {
                    __try { *(BYTE *)(ULONG_PTR)(mgrReq2 + 0x160) = 1; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                    logf("PLACER-FIX mgrReq+0x160 was 0 -> 1 at type1 len=%d", (int)len);
                    b160 = 1;
                }
            }
            if (chrMgr) diag_rd32(chrMgr + 0x3C, &chrObj);
            if (chrObj) diag_rd32(chrObj + 0x284, &chr284);
            if (len > 44 && chrObj && chr284 > 0xF423F) {  // B2c-50: blob-tick gate [chr+0x284]<=0xF423F (unsigned ja); index 0 = local chr
                __try { *(DWORD *)(ULONG_PTR)(chrObj + 0x284) = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
                logf("PLACER-FIX chr284 was %08X -> 0 at genuine type1 len=%d", chr284, (int)len);
                chr284 = 0;
            }
            if (gmgr2) diag_rd32(gmgr2 + 0x94, &gm94b);
            static volatile LONG p1log = 0;
            if (len != 44 || InterlockedIncrement(&p1log) <= 5)
                logf("PLACER-PREP len=%d mgrReq=%08X b160=%02X chr284=%08X gmgr94=%d tid=%lu", (int)len, mgrReq2, b160, chr284, (int)(gm94b & 0xFF), GetCurrentThreadId());
        }
        if (type == 2) {  // B2c-30: why didn't C141A0 match? dump PeerInfo guid bytes + db entries
            DWORD pg = 0, p0 = 0, p1 = 0, p2 = 0, p3 = 0;
            diag_rd32(g_fakeSosPayload + 0x10, &pg);
            if (pg) {
                diag_rd32(pg, &p0);
                diag_rd32(pg + 4, &p1);
                diag_rd32(pg + 8, &p2);
                diag_rd32(pg + 0xC, &p3);
            }
            logf("ACK-DIAG peerInfo=%08X peerInfoDwords=%08X/%08X/%08X/%08X ackPairBuf=%08X/%08X", pg, p0, p1, p2, p3, *(DWORD *)g_injectBuf, *(DWORD *)(g_injectBuf + 4));
            DWORD sentNode = 0, first = 0;
            if (g_pSosDb && diag_rd32(g_pSosDb + 0x24, &sentNode) && sentNode && diag_rd32(sentNode, &first)) {
                DWORD node = first;
                for (int ei = 0; ei < 6 && node && node != sentNode; ei++) {
                    DWORD en = 0, nxt = 0, e4 = 0, e18 = 0, e1C = 0, e8B = 0, eg = 0;
                    diag_rd32(node + 8, &en);
                    diag_rd32(node, &nxt);
                    if (en) {
                        diag_rd32(en + 4, &e4);
                        diag_rd32(en + 0x18, &e18);
                        diag_rd32(en + 0x1C, &e1C);
                        diag_rd32(en + 0x8B, &e8B);
                        diag_rd32(en + 8, &eg);
                    }
                    logf("ACK-DIAG entry=%08X type04=%08X guid0=%08X pair=%08X/%08X b8B=%02X", en, e4, eg, e18, e1C, e8B & 0xFF);
                    node = nxt;
                }
            }
        }
    }
}
static void diagB25580_log(DWORD ecxReg, DWORD a1idx, DWORD a2buf, DWORD a3len) {
    static int n = 0;
    n++;
    DWORD fdw0 = 0;
    diag_rd32(a2buf, &fdw0);
    // B2c-47: queueing moved to diagB26CF0_log (B25580 delivery is not called on host since B2c-44).
    if (n > 300 && (n % 100) != 0) return;
    DWORD vecb = 0, ent = 0, st = 0xFFFFFFFF, descA = 0, fdw = 0, dA44 = 0xFFFFFFFF;
    if ((int)a1idx >= 0 && a1idx < 0x1000) {
        diag_rd32(ecxReg + 0xC, &vecb);
        if (vecb) diag_rd32(vecb + a1idx * 4, &ent);
    }
    if (ent) {
        diag_rd32(ent + 0x20, &st);
        diag_rd32(ent + 8, &descA);
    }
    if (descA) diag_rd32(descA + 0x44, &dA44);
    diag_rd32(a2buf, &fdw);
    logf("DIAGB25580 #%d chan=%08X idx=%d buf=%08X len=%d first=%08X entry=%08X state20=%d descA=%08X descA44=%d",
         n, ecxReg, (int)a1idx, a2buf, (int)a3len, (unsigned)fdw, ent, (int)st, (unsigned)descA, (int)dA44);
}
__declspec(naked) static void diagB25580_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diagB25580_log
        add esp, 16
        popad
        jmp dword ptr [g_b2558Tramp]
    }
}
// B2c-7: FindChannel (0xB26250) address-match diagnostic.
static BYTE *g_b2625Tramp = NULL;
static void diagB26250_log(DWORD ecxReg, DWORD a1from) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD beg = 0, end = 0;
    int cnt = -1;
    diag_rd32(ecxReg + 0xC, &beg);
    diag_rd32(ecxReg + 0x10, &end);
    if (beg && end >= beg) cnt = (int)((end - beg) / 4);
    logf("DIAGB26250 #%d chan=%08X vecBegin=%08X vecEnd=%08X count=%d from=%08X", n, ecxReg, beg, end, cnt, a1from);
    if (n <= 60) {
        if (a1from) dump16("DIAGB26250 fromAddr", a1from);
        if (beg) dump16("DIAGB26250 vecBegin+0x10", beg + 0x10);
        if (beg && cnt > 0) {
            DWORD ent = 0;
            diag_rd32(beg, &ent);
            if (ent) {
                dump16("DIAGB26250 entry0+0x00", ent);
                dump16("DIAGB26250 entry0+0x10addr", ent + 0x10);
                dump16("DIAGB26250 entry0+0x20", ent + 0x20);
            }
        }
    }
}
__declspec(naked) static void diagB26250_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diagB26250_log
        add esp, 8
        popad
        jmp dword ptr [g_b2625Tramp]
    }
}
// B2c-9: entry disconnect/reset caller diagnostics.
static BYTE *g_b2c220Tramp = NULL;
static BYTE *g_b341Tramp = NULL;
static void diagB2C220_log(DWORD ecxReg, DWORD retaddr, DWORD a1idx) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD vecb = 0, ent = 0, st = 0xFFFFFFFF;
    diag_rd32(ecxReg + 0xC, &vecb);
    if (vecb && (int)a1idx >= 0 && a1idx < 0x1000) diag_rd32(vecb + a1idx * 4, &ent);
    if (ent) diag_rd32(ent + 0x20, &st);
    logf("DIAGB2C220 #%d chan=%08X ret=%08X idx=%d entry=%08X state20=%d", n, ecxReg, retaddr, (int)a1idx, ent, (int)st);
}
static void diagB2C220_guardlog() {
    logf("DISCONNECT-GUARD chan=%08X idx=0 entry=%08X skipped", g_tport6004, g_connectEntry);
}
__declspec(naked) static void diagB2C220_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diagB2C220_log
        add esp, 12
        popad
        jmp dword ptr [g_b2c220Tramp]
    }
}
static void diagB341D0_log(DWORD ecxReg, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD st = 0xFFFFFFFF;
    diag_rd32(ecxReg + 0x20, &st);
    logf("DIAGB341D0 #%d entry=%08X ret=%08X state20pre=%d", n, ecxReg, retaddr, (int)st);
}
static void diagB341D0_guardlog() {
    logf("RESET-GUARD entry=%08X skipped", g_connectEntry);
}
__declspec(naked) static void diagB341D0_hook() {
    __asm {
        pushad
        mov eax, [esp + 0x18]
        push eax
        call is_managed_connect_entry
        add esp, 4
        test eax, eax
        jz normalr
        call diagB341D0_guardlog
        popad
        ret
normalr:
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diagB341D0_log
        add esp, 8
        popad
        jmp dword ptr [g_b341Tramp]
    }
}
// B2c-10: channel remove (0xB27210) guard for our Connect entry.
static BYTE *g_b27210Tramp = NULL;
static void diagB27210_log(DWORD ecxReg, DWORD retaddr, DWORD a1idx) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    logf("DIAGB27210 #%d chan=%08X ret=%08X idx=%d", n, ecxReg, retaddr, (int)a1idx);
}
static void diagB27210_guardlog() {
    logf("REMOVE-GUARD chan=%08X idx=0 entry=%08X skipped", g_tport6004, g_connectEntry);
}
__declspec(naked) static void diagB27210_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diagB27210_log
        add esp, 12
        popad
        jmp dword ptr [g_b27210Tramp]
    }
}
// B2c-12: disconnect-sweep guard (0xB2DA10) + slot2 advance log (0xB34040).
static BYTE *g_b2da10Tramp = NULL;
static BYTE *g_b3404Tramp = NULL;
static void diagB2DA10_log(DWORD ecxReg, DWORD retaddr, DWORD a1bl) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    logf("DIAGB2DA10 #%d chan=%08X ret=%08X bl=%u", n, ecxReg, retaddr, a1bl & 0xFF);
}
__declspec(naked) static void diagB2DA10_hook() {
    __asm {
        pushad
        cmp byte ptr [esp + 0x24], 0
        je normalw
        mov eax, [esp + 0x18]
        cmp eax, dword ptr [g_tport6004]
        jne normalw
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diagB2DA10_log
        add esp, 12
        popad
        xor eax, eax
        ret 4
normalw:
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diagB2DA10_log
        add esp, 12
        popad
        jmp dword ptr [g_b2da10Tramp]
    }
}
static void diagB34040_log(DWORD ecxReg, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD st = 0xFFFFFFFF, descA = 0, descB = 0, dBvt = 0, dB0c = 0;
    diag_rd32(ecxReg + 0x20, &st);
    diag_rd32(ecxReg + 8, &descA);
    diag_rd32(ecxReg + 0xC, &descB);
    if (descB) {
        diag_rd32(descB, &dBvt);
        diag_rd32(descB + 0xC, &dB0c);
    }
    logf("DIAGB34040 #%d entry=%08X ret=%08X state20pre=%d descA=%08X descB=%08X descBvtbl=%08X descB+0xC=%08X",
         n, ecxReg, retaddr, (int)st, (unsigned)descA, (unsigned)descB, (unsigned)dBvt, (unsigned)dB0c);
}
static void diagB34040_guardlog() {
    DWORD descA = 0, descB = 0, dBvt = 0, dB0c = 0, dB14 = 0, dAvt = 0, dA38 = 0, dA44 = 0xFFFFFFFF, dAcap = 0;
    diag_rd32(g_connectEntry + 8, &descA);
    diag_rd32(g_connectEntry + 0xC, &descB);
    if (descA) {
        diag_rd32(descA, &dAvt);
        if (dAvt) diag_rd32(dAvt + 0x38, &dA38);
        diag_rd32(descA + 0x44, &dA44);
        diag_rd32(descA + 0x38, &dAcap);
    }
    if (descB) {
        diag_rd32(descB, &dBvt);
        diag_rd32(descB + 0xC, &dB0c);
        if (dBvt) diag_rd32(dBvt + 0x14, &dB14);
    }
    logf("SLOT2-GUARD entry=%08X advance skipped descA=%08X descAvtbl=%08X descAvt38=%08X descA44=%d descAcap38=%X descB=%08X descBvtbl=%08X descB0C=%08X descBvt14=%08X",
         g_connectEntry, (unsigned)descA, (unsigned)dAvt, (unsigned)dA38, (int)dA44, (unsigned)dAcap, (unsigned)descB, (unsigned)dBvt, (unsigned)dB0c, (unsigned)dB14);
}
__declspec(naked) static void diagB34040_hook() {
    __asm {
        pushad
        mov eax, [esp + 0x18]
        push eax
        call is_managed_connect_entry
        add esp, 4
        test eax, eax
        jz normal2
        call diagB34040_guardlog
        popad
        ret
normal2:
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diagB34040_log
        add esp, 8
        popad
        jmp dword ptr [g_b3404Tramp]
    }
}
// B2c-16: Z packet-processor guard (0xB336F0, ret 0xC). Called from descA
// slot14 with ecx=[descA+0x50] (Z channel); skip when Z not yet created.
static BYTE *g_b336Tramp = NULL;
static void diagB336F0_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    if (n > 200 && (n % 100) != 0) return;
    DWORD st14 = 0xFFFFFFFF, f0c = 0;
    diag_rd32(ecxReg + 0x14, &st14);
    diag_rd32(ecxReg + 0xC, &f0c);
    logf("DIAGB336F0 #%d Z=%08X state14=%d descB0C=%08X", n, ecxReg, (int)st14, (unsigned)f0c);
}
static void diagB336F0_guardlog(DWORD ecxReg) {
    logf("Z-GUARD B336F0 skipped Z=%08X invalid", ecxReg);
}
__declspec(naked) static void diagB336F0_hook() {
    __asm {
        pushad
        mov eax, [esp + 0x18]
        cmp eax, 0x10000
        jb guardz
        push dword ptr [esp + 0x18]
        call diagB336F0_log
        add esp, 4
        popad
        jmp dword ptr [g_b336Tramp]
    guardz:
        push dword ptr [esp + 0x18]
        call diagB336F0_guardlog
        add esp, 4
        popad
        xor eax, eax
        ret 0xC
    }
}
// B2c-22: CRT abort-path tracers. WER shows the fatal abort at DATA+0x6F17F0
// (inside abort helper 0xAF17BD), but VEH never sees 0x40000015 in this CRT.
// Hook both helpers to capture the caller stack at the source.
static BYTE *g_af17Tramp = NULL;
static BYTE *g_af126Tramp = NULL;
static void abortpath_log(int which, DWORD retaddr) {
    static int counts[2] = {0, 0};
    int n = counts[which]++;
    if (n >= 6 && (n % 50) != 0) return;
    logf("%s #%d ret=%08X tid=%lu", which ? "DIAGAF126B" : "DIAGAF17BD", n, retaddr, GetCurrentThreadId());
    if (g_captureBT) {
        void *fr[24];
        USHORT c = g_captureBT(0, 24, fr, FALSE);
        for (USHORT i = 0; i < c && i < 18; i++)
            logf("  %s frame[%u]=%08X", which ? "DIAGAF126B" : "DIAGAF17BD", (unsigned)i, (DWORD)fr[i]);
    }
}
static void diag_af17bd_log(DWORD r) { abortpath_log(0, r); }
static void diag_af126b_log(DWORD r) { abortpath_log(1, r); }
__declspec(naked) static void diag_af17bd_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diag_af17bd_log
        add esp, 4
        popad
        jmp dword ptr [g_af17Tramp]
    }
}
__declspec(naked) static void diag_af126b_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diag_af126b_log
        add esp, 4
        popad
        jmp dword ptr [g_af126Tramp]
    }
}
// B2c-25: sign-packet + bad_alloc diagnostics.
static BYTE *g_c11fTramp = NULL;
static BYTE *g_c136Tramp = NULL;
static BYTE *g_46b6Tramp = NULL;
static BYTE *g_ae50Tramp = NULL;
static void diagC11FD0_log(DWORD sizeEax, DWORD srcArg, DWORD typeArg) {
    static int n = 0;
    n++;
    DWORD s0 = 0, s1 = 0, s2 = 0, s3 = 0;
    if (srcArg) {
        diag_rd32(srcArg, &s0);
        diag_rd32(srcArg + 4, &s1);
        diag_rd32(srcArg + 8, &s2);
        diag_rd32(srcArg + 0xC, &s3);
    }
    if (typeArg != 0 || n <= 40)
        logf("DIAGC11FD0 #%d size=%d type=%d src=%08X srcDwords=%08X/%08X/%08X/%08X", n, (int)sizeEax, (int)typeArg, srcArg, s0, s1, s2, s3);
}
__declspec(naked) static void diagC11FD0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diagC11FD0_log
        add esp, 12
        popad
        jmp dword ptr [g_c11fTramp]
    }
}
static void diagC136E0_log(DWORD tmpl) {
    static int n = 0;
    n++;
    DWORD t0 = 0, t4 = 0, t8 = 0, tC = 0, t10 = 0, t18 = 0, t1C = 0, p24 = 0, p28 = 0, p2C = 0;
    if (tmpl) {
        diag_rd32(tmpl + 0, &t0);
        diag_rd32(tmpl + 4, &t4);
        diag_rd32(tmpl + 8, &t8);
        diag_rd32(tmpl + 0xC, &tC);
        diag_rd32(tmpl + 0x10, &t10);
        diag_rd32(tmpl + 0x18, &t18);
        diag_rd32(tmpl + 0x1C, &t1C);
        diag_rd32(tmpl + 0x24, &p24);
        diag_rd32(tmpl + 0x28, &p28);
        diag_rd32(tmpl + 0x2C, &p2C);
    }
    if (t0 != 7 || n <= 40)
        logf("DIAGC136E0 #%d tmpl=%08X type=%d f4=%08X pair=%08X/%08X f10=%08X seq=%08X/%08X pos=%08X/%08X/%08X", n, tmpl, (int)t0, t4, t8, tC, t10, t18, t1C, p24, p28, p2C);
}
__declspec(naked) static void diagC136E0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diagC136E0_log
        add esp, 4
        popad
        jmp dword ptr [g_c136Tramp]
    }
}
static void diag46B670_log(DWORD count) {
    if (count <= 0x10000) return;
    static volatile LONG n = 0;
    LONG c = InterlockedIncrement(&n);
    if (c > 6) return;
    logf("DIAG46B670 HUGE count=%d bytes=%d tid=%lu", (int)count, (int)(count * 4), GetCurrentThreadId());
    if (g_captureBT) {
        void *fr[24];
        USHORT cc = g_captureBT(0, 24, fr, FALSE);
        for (USHORT i = 0; i < cc && i < 18; i++) logf("  DIAG46B670 frame[%u]=%08X", (unsigned)i, (DWORD)fr[i]);
    }
}
__declspec(naked) static void diag46B670_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call diag46B670_log
        add esp, 4
        popad
        jmp dword ptr [g_46b6Tramp]
    }
}
static void diagAE501C_log(DWORD retaddr) {
    static volatile LONG n = 0;
    LONG c = InterlockedIncrement(&n);
    if (c > 6) return;
    logf("DIAGAE501C #%ld ret=%08X tid=%lu", (long)c, retaddr, GetCurrentThreadId());
    if (g_captureBT) {
        void *fr[24];
        USHORT cc = g_captureBT(0, 24, fr, FALSE);
        for (USHORT i = 0; i < cc && i < 18; i++) logf("  DIAGAE501C frame[%u]=%08X", (unsigned)i, (DWORD)fr[i]);
    }
}
__declspec(naked) static void diagAE501C_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diagAE501C_log
        add esp, 4
        popad
        jmp dword ptr [g_ae50Tramp]
    }
}
// B2c-26: broadcast type-1 + targeted type-1 + sign source diagnostics.
static BYTE *g_fcb3Tramp = NULL;
static BYTE *g_fcb0Tramp = NULL;
static BYTE *g_fcafTramp = NULL;
static BYTE *g_c14cTramp = NULL;
static BYTE *g_c147Tramp = NULL;
static BYTE *g_c168Tramp = NULL;
static void payload_list_walk_log(const char *tag, DWORD cont, DWORD listOff) {
    DWORD sentAddr = cont + listOff, sentNode = 0, first = 0;
    if (!diag_rd32(sentAddr, &sentNode) || !sentNode || !diag_rd32(sentNode, &first)) { logf("%s cont=%08X sentAddr=%08X unreadable", tag, cont, sentAddr); return; }
    DWORD node = first;
    int cnt = 0, fakeFound = 0;
    char buf[384];
    int bl = 0;
    buf[0] = 0;
    while (node && node != sentNode && cnt < 8) {
        DWORD pl = 0, nxt = 0, qs = 0, qf = 0, qp = 0, qt = 0, ql = 0;
        diag_rd32(node + 8, &pl);
        if (pl == g_fakeSosPayload) fakeFound = 1;
        DWORD qinfo = 0xFFFFFFFF;
        if (pl && diag_rd32(pl + 0x20, &qs) && qs && diag_rd32(qs, &qf) && qf && qf != qs && diag_rd32(qf + 8, &qp) && qp) {
            diag_rd32(qp + 4, &qt);
            diag_rd32(qp + 6, &ql);
            qinfo = ((qt & 0xFF) << 16) | (ql & 0xFFFF);
        }
        int w = _snprintf_s(buf + bl, sizeof(buf) - bl, _TRUNCATE, " %08X(q=%08X)", pl, qinfo);
        if (w < 0) break;
        bl += w;
        cnt++;
        diag_rd32(node, &nxt);
        node = nxt;
    }
    logf("%s cont=%08X countShown=%d fakePresent=%d list:%s", tag, cont, cnt, fakeFound, buf);
}
static void diagFCB320_log(DWORD retaddr) {
    static int n = 0;
    n++;
    if (n <= 10) logf("DIAGFCB320 #%d ret=%08X tid=%lu", n, retaddr, GetCurrentThreadId());
}
__declspec(naked) static void diagFCB320_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diagFCB320_log
        add esp, 4
        popad
        jmp dword ptr [g_fcb3Tramp]
    }
}
static void diagFCB040_log(DWORD structEcx) {
    static int n = 0;
    n++;
    DWORD mgrB = *(DWORD *)0x13E0824;
    DWORD cont = 0;
    if (mgrB) diag_rd32(mgrB + 0xB60, &cont);
    if (n <= 15) {
        logf("DIAGFCB040 #%d struct=%08X mgrB=%08X cont=%08X", n, structEcx, mgrB, cont);
        if (cont) payload_list_walk_log("DIAGFCB040 bcastList", cont, 0x10);
    }
}
__declspec(naked) static void diagFCB040_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diagFCB040_log
        add esp, 4
        popad
        jmp dword ptr [g_fcb0Tramp]
    }
}
static void diagFCAF20_log(DWORD contArg) {
    static int n = 0;
    n++;
    if (n <= 15 && contArg) payload_list_walk_log("DIAGFCAF20 list", contArg, 0x10);
}
__declspec(naked) static void diagFCAF20_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call diagFCAF20_log
        add esp, 4
        popad
        jmp dword ptr [g_fcafTramp]
    }
}
static void diagC14C70_log(DWORD a1, DWORD entry, DWORD blobobj) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD bg = 0, bl2 = 0, e18 = 0, e1C = 0;
    if (blobobj) {
        diag_rd32(blobobj, &bg);
        diag_rd32(blobobj + 8, &bl2);
    }
    if (entry) {
        diag_rd32(entry + 0x18, &e18);
        diag_rd32(entry + 0x1C, &e1C);
    }
    logf("DIAGC14C70 #%d a1=%08X entry=%08X entryPair=%08X/%08X blobobj=%08X blobGuid=%08X blobLen=%d", n, a1, entry, e18, e1C, blobobj, bg, (int)bl2);
}
__declspec(naked) static void diagC14C70_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        call diagC14C70_log
        add esp, 12
        popad
        jmp dword ptr [g_c14cTramp]
    }
}
static void diagC14790_log(DWORD eaxBlob, DWORD stackArg) {
    static int n = 0;
    n++;
    if (n <= 30) logf("DIAGC14790 #%d eaxBlob=%08X stackArg=%08X tid=%lu", n, eaxBlob, stackArg, GetCurrentThreadId());
}
__declspec(naked) static void diagC14790_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diagC14790_log
        add esp, 8
        popad
        jmp dword ptr [g_c147Tramp]
    }
}
static void diagC168E0_log(DWORD eaxArg, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n <= 40) logf("DIAGC168E0 #%d eaxArg=%08X a1=%08X a2=%08X a3=%08X tid=%lu", n, eaxArg, a1, a2, a3, GetCurrentThreadId());
}
__declspec(naked) static void diagC168E0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x28]
        call diagC168E0_log
        add esp, 16
        popad
        jmp dword ptr [g_c168Tramp]
    }
}
// B2c-27: DL_PANIC capturers. Crash chain: assert site -> thunk 0x558230 ->
// panic handler 0x558150 -> throw bad_alloc template (AE501C) -> unhandled
// filter AF3F54 -> abort. Log panic args (file/line) + caller stack.
static BYTE *g_558230Tramp = NULL;
static BYTE *g_558150Tramp = NULL;
static void diag558230_log(DWORD retaddr, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n > 120) return;
    char fbuf[96];
    fbuf[0] = 0;
    if (a1 >= 0x401000 && a1 < 0x1300000) {
        __try {
            const char *s = (const char *)(ULONG_PTR)a1;
            int i = 0;
            while (i < 90 && s[i] >= 32 && s[i] < 127) { fbuf[i] = s[i]; i++; }
            fbuf[i] = 0;
        } __except (EXCEPTION_EXECUTE_HANDLER) { fbuf[0] = 0; }
    }
    logf("DIAG558230 #%d ret=%08X a1=%08X(%s) a2=%08X a3=%08X tid=%lu", n, retaddr, a1, fbuf, a2, a3, GetCurrentThreadId());
    if (g_captureBT) {
        void *fr[24];
        USHORT cc = g_captureBT(0, 24, fr, FALSE);
        for (USHORT i = 0; i < cc && i < 16; i++) logf("  DIAG558230 frame[%u]=%08X", (unsigned)i, (DWORD)fr[i]);
    }
}
__declspec(naked) static void diag558230_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        call diag558230_log
        add esp, 16
        popad
        jmp dword ptr [g_558230Tramp]
    }
}
static void diag558150_log(DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 20) return;
    logf("DIAG558150 #%d ret=%08X tid=%lu", n, retaddr, GetCurrentThreadId());
    if (g_captureBT) {
        void *fr[24];
        USHORT cc = g_captureBT(0, 24, fr, FALSE);
        for (USHORT i = 0; i < cc && i < 16; i++) logf("  DIAG558150 frame[%u]=%08X", (unsigned)i, (DWORD)fr[i]);
    }
}
__declspec(naked) static void diag558150_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diag558150_log
        add esp, 4
        popad
        jmp dword ptr [g_558150Tramp]
    }
}
// B2c-29: receiver-side confirmations (type-1 store, type-2 ack landing, enqueue).
static BYTE *g_c14aTramp = NULL;
static BYTE *g_c141Tramp = NULL;
static BYTE *g_5214Tramp = NULL;
static void diagC14A30_log(DWORD db, DWORD ediPayload, DWORD spPayload, DWORD packet) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD ty = 0, ln = 0, buf = 0, b0 = 0, b4 = 0, bC = 0;
    if (packet) {
        diag_rd32(packet + 4, &ty);
        diag_rd32(packet + 6, &ln);
        diag_rd32(packet + 8, &buf);
    }
    if (buf) {
        diag_rd32(buf, &b0);
        diag_rd32(buf + 4, &b4);
        diag_rd32(buf + 0xC, &bC);
    }
    logf("DIAGC14A30 #%d db=%08X ediPayload=%08X spPayload=%08X pkt=%08X type=%d len=%d buf=%08X bufPair=%08X/%08X bufC=%08X", n, db, ediPayload, spPayload, packet, (int)(ty & 0xFF), (int)(ln & 0xFFFF), buf, b0, b4, bC);
}
__declspec(naked) static void diagC14A30_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x08]
        push dword ptr [esp + 0x24]
        call diagC14A30_log
        add esp, 16
        popad
        jmp dword ptr [g_c14aTramp]
    }
}
static void diagC141FE_log(DWORD entry) {
    DWORD b8B = 0xFF, pr18 = 0, pr1C = 0, g0 = 0;
    if (entry) {
        DWORD t4 = 0xFF;
        diag_rd32(entry + 4, &t4);
        diag_rd32(entry + 0x8B, &b8B);
        diag_rd32(entry + 0x18, &pr18);
        diag_rd32(entry + 0x1C, &pr1C);
        diag_rd32(entry + 8, &g0);
        if (t4 == 0) {  // B2c-33/134/142: trigger seed/register for type0 sign entries across up to 8 tracked signs
            int si = sign_track_find_or_alloc(pr18, pr1C);
            g_signs[si].entry = entry;
            g_signs[si].lastSeenTick = GetTickCount();
            g_ackEntry = entry;
            g_ackPair0 = pr18;
            g_ackPair1 = pr1C;
            InterlockedExchange(&g_ackPending, 1);
        }
    }
    static int n = 0;
    n++;
    if (n > 30) return;
    logf("DIAGC141FE #%d entry=%08X preB8B=%02X pair=%08X/%08X guid0=%08X tid=%lu", n, entry, b8B & 0xFF, pr18, pr1C, g0, GetCurrentThreadId());
}
__declspec(naked) static void diagC141FE_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x04]
        call diagC141FE_log
        add esp, 4
        popad
        jmp dword ptr [g_c141Tramp]
    }
}
static void diag5214D0_log(DWORD payload, DWORD pkt) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD ty = 0, ln = 0;
    if (pkt) {
        diag_rd32(pkt + 4, &ty);
        diag_rd32(pkt + 6, &ln);
    }
    if ((ty & 0xFF) != 0 || n <= 20)
        logf("DIAG5214D0 #%d payload=%08X fake=%d bcast=%d pkt=%08X type=%d len=%d", n, payload, payload == g_fakeSosPayload, payload == g_bcastPayload, pkt, (int)(ty & 0xFF), (int)(ln & 0xFFFF));
}
__declspec(naked) static void diag5214D0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diag5214D0_log
        add esp, 8
        popad
        jmp dword ptr [g_5214Tramp]
    }
}
// B2c-32: spawn-chain diagnostics (snapshot gate, ack query, request create, collectors, spawn calls).
static BYTE *g_c1458Tramp = NULL;
static BYTE *g_c1411Tramp = NULL;
static BYTE *g_ddc73Tramp = NULL;
static BYTE *g_c1404Tramp = NULL;
static BYTE *g_dda5Tramp = NULL;
static BYTE *g_ddb1Tramp = NULL;
static void diagC14580_log(DWORD entry) {
    static int n = 0;
    n++;
    DWORD t4 = 0xFF, g0 = 0, mgrB = *(DWORD *)0x13E0824, a28 = 0xFFFFFFFF, mg0 = 0;
    if (entry) {
        diag_rd32(entry + 4, &t4);
        diag_rd32(entry + 8, &g0);
    }
    if (mgrB) {
        diag_rd32(mgrB + 0xA28, &a28);
        diag_rd32(mgrB + 0xA00, &mg0);
    }
    static int n0 = 0;
    int show = (n <= 30) || ((t4 & 0xFF) == 0 && ++n0 <= 30);
    if (show)
        logf("DIAGC14580 #%d entry=%08X type04=%d guid0=%08X mgrA28=%08X mgrGuid0=%08X", n, entry, (int)(t4 & 0xFF), g0, a28, mg0);
}
__declspec(naked) static void diagC14580_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x00]
        call diagC14580_log
        add esp, 4
        popad
        jmp dword ptr [g_c1458Tramp]
    }
}
static void diagC14110_log(DWORD db, DWORD arg) {
    static int n = 0;
    n++;
    if (n > 30) return;
    logf("DIAGC14110 #%d db=%08X arg=%08X tid=%lu", n, db, arg, GetCurrentThreadId());
    DWORD sent = 0, first = 0;
    if (db && diag_rd32(db + 0x70, &sent) && sent && diag_rd32(sent, &first)) {
        DWORD node = first;
        for (int i = 0; i < 6 && node && node != sent; i++) {
            DWORD wrap = 0, nxt = 0, w4 = 0, w4v = 0, st8 = 0xFF;
            diag_rd32(node + 8, &wrap);
            diag_rd32(node, &nxt);
            if (wrap) {
                diag_rd32(wrap + 4, &w4);
                diag_rd32(wrap + 8, &st8);
            }
            if (w4) diag_rd32(w4, &w4v);
            logf("  DIAGC14110 snap wrap=%08X wrap4=%08X [wrap4]=%08X state8=%02X", wrap, w4, w4v, st8 & 0xFF);
            node = nxt;
        }
    }
}
__declspec(naked) static void diagC14110_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diagC14110_log
        add esp, 8
        popad
        jmp dword ptr [g_c1411Tramp]
    }
}
static void diagDDC730_log(DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 20) return;
    logf("DIAGDDC730 #%d ret=%08X tid=%lu", n, retaddr, GetCurrentThreadId());
    if (g_captureBT) {
        void *fr[16];
        USHORT cc = g_captureBT(0, 16, fr, FALSE);
        for (USHORT i = 0; i < cc && i < 10; i++) logf("  DIAGDDC730 frame[%u]=%08X", (unsigned)i, (DWORD)fr[i]);
    }
}
__declspec(naked) static void diagDDC730_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diagDDC730_log
        add esp, 4
        popad
        jmp dword ptr [g_ddc73Tramp]
    }
}
static void diagC14040_log(DWORD db) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD sent = 0, first = 0;
    int cnt3 = 0, cntAll = 0;
    if (db && diag_rd32(db + 0x70, &sent) && sent && diag_rd32(sent, &first)) {
        DWORD node = first;
        for (int i = 0; i < 16 && node && node != sent; i++) {
            DWORD wrap = 0, nxt = 0, st8 = 0;
            diag_rd32(node + 8, &wrap);
            diag_rd32(node, &nxt);
            if (wrap) { diag_rd32(wrap + 8, &st8); if ((st8 & 0xFF) == 3) cnt3++; }
            cntAll++;
            node = nxt;
        }
    }
    logf("DIAGC14040 #%d db=%08X snaps=%d state3=%d tid=%lu", n, db, cntAll, cnt3, GetCurrentThreadId());
}
__declspec(naked) static void diagC14040_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call diagC14040_log
        add esp, 4
        popad
        jmp dword ptr [g_c1404Tramp]
    }
}
static void diagDDA5A0_log(DWORD a1) {
    static int n = 0;
    n++;
    if (n <= 20) logf("DIAGDDA5A0 #%d a1=%08X tid=%lu", n, a1, GetCurrentThreadId());
}
__declspec(naked) static void diagDDA5A0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call diagDDA5A0_log
        add esp, 4
        popad
        jmp dword ptr [g_dda5Tramp]
    }
}
static void diagDDB140_log(DWORD a1) {
    static int n = 0;
    n++;
    if (n <= 20) logf("DIAGDDB140 #%d a1=%08X tid=%lu", n, a1, GetCurrentThreadId());
}
__declspec(naked) static void diagDDB140_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call diagDDB140_log
        add esp, 4
        popad
        jmp dword ptr [g_ddb1Tramp]
    }
}
// B2c-35: spawn-chain diagnostics (updater / mesh spawn / register / branch / req2 / blob pick).
static BYTE *g_ddceaTramp = NULL;
static BYTE *g_dda65Tramp = NULL;
static BYTE *g_ddc34Tramp = NULL;
static BYTE *g_ddc1Tramp = NULL;
static BYTE *g_ddb6Tramp = NULL;
static BYTE *g_c13e6Tramp = NULL;
static void diagDDCEA0_log(DWORD retaddr) {
    static int n = 0;
    n++;
    if (n <= 20) logf("DIAGDDCEA0 #%d ret=%08X tid=%lu", n, retaddr, GetCurrentThreadId());
}
__declspec(naked) static void diagDDCEA0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        call diagDDCEA0_log
        add esp, 4
        popad
        jmp dword ptr [g_ddceaTramp]
    }
}
static void diagDDA650_log(DWORD obj, DWORD mgr) {
    static int n = 0;
    n++;
    DWORD ty = 0xFF, fl23 = 0xFF, flags = 0xFFFFFFFF;
    DWORD px = 0, py = 0, pz = 0, pa = 0;
    if (obj) {
        diag_rd32(obj + 0x22, &ty);
        diag_rd32(obj + 0x23, &fl23);
    }
    if ((ty & 0xFF) == 0 && (fl23 & 0xFF) == 1 && obj && mgr) {  // B2c-45/135/142: capture for multi-sign tracking
        g_signCopyObj = obj;
        g_signCopyMgr = mgr;
        // Bind to most recent registered sign awaiting a spawned copyObj
        for (int si = 7; si >= 0; si--) {
            if (g_signs[si].used && g_signs[si].regDone && !g_signs[si].summonDone && g_signs[si].copyObj == 0) {
                g_signs[si].copyObj = obj;
                g_signs[si].copyMgr = mgr;
                break;
            }
        }
    }
    if (!g_verboseLog || (n > 30 && (n % 500) != 0)) return;
    if (obj) {
        diag_rd32(obj + 8, &px);
        diag_rd32(obj + 0xC, &py);
        diag_rd32(obj + 0x10, &pz);
        diag_rd32(obj + 0x14, &pa);
        if ((ty & 0xFF) < 0x20) diag_rd32(0x134141C + (ty & 0xFF) * 20, &flags);
    }
    logf("DIAGDDA650 #%d obj=%08X mgr=%08X type22=%d flag23=%02X tableFlags=%02X posBits=%08X/%08X/%08X/%08X tid=%lu", n, obj, mgr, (int)(ty & 0xFF), fl23 & 0xFF, flags & 0xFF, px, py, pz, pa, GetCurrentThreadId());
}
__declspec(naked) static void diagDDA650_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x14]
        push dword ptr [esp + 0x1C]
        call diagDDA650_log
        add esp, 8
        popad
        jmp dword ptr [g_dda65Tramp]
    }
}
static DWORD g_ddc340Block = 0;
static void diagDDC340_log(DWORD mgr, DWORD obj) {
    static int n = 0;
    n++;
    DWORD ty = 0xFF, st = 0xFFFFFFFF, key = 0;
    if (obj) {
        diag_rd32(obj + 0x22, &ty);
        diag_rd32(obj + 0x88, &st);
        diag_rd32(obj, &key);
    }
    if ((ty & 0xFF) == 7) g_ddc340Block = 1;
    if (n > 30) return;
    logf("DIAGDDC340 #%d mgr=%08X obj=%08X key=%08X type22=%d state88=%08X%s tid=%lu", n, mgr, obj, key, (int)(ty & 0xFF), st, ((ty & 0xFF) == 7) ? " BLOCKED" : "", GetCurrentThreadId());
}
__declspec(naked) static void diagDDC340_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x04]
        call diagDDC340_log
        add esp, 8
        cmp dword ptr [g_ddc340Block], 0
        je ddc340orig
        mov dword ptr [g_ddc340Block], 0
        popad
        ret 4
    ddc340orig:
        popad
        jmp dword ptr [g_ddc34Tramp]
    }
}
static void diagDDC1E0_log(DWORD obj, DWORD mgr) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD ty = 0xFF, st = 0xFFFFFFFF;
    if (obj) {
        diag_rd32(obj + 0x22, &ty);
        diag_rd32(obj + 0x88, &st);
    }
    logf("DIAGDDC1E0 #%d obj=%08X state88=%08X type22=%d mgr=%08X tid=%lu", n, obj, st, (int)(ty & 0xFF), mgr, GetCurrentThreadId());
}
__declspec(naked) static void diagDDC1E0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        push dword ptr [esp + 0x08]
        call diagDDC1E0_log
        add esp, 8
        popad
        jmp dword ptr [g_ddc1Tramp]
    }
}
static void diagDDB6C0_log(DWORD req1) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD key = 0, ty = 0xFF;
    if (req1) {
        diag_rd32(req1, &key);
        diag_rd32(req1 + 0x22, &ty);
    }
    logf("DIAGDDB6C0 #%d req1=%08X key=%08X type22=%d tid=%lu", n, req1, key, (int)(ty & 0xFF), GetCurrentThreadId());
}
__declspec(naked) static void diagDDB6C0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x1C]
        call diagDDB6C0_log
        add esp, 4
        popad
        jmp dword ptr [g_ddb6Tramp]
    }
}
static void diagC13E60_log(DWORD db, DWORD mask) {
    static int n = 0;
    n++;
    if (n > 30 && (n % 200) != 0) return;
    logf("DIAGC13E60 #%d db=%08X mask=%08X tid=%lu", n, db, mask, GetCurrentThreadId());
}
__declspec(naked) static void diagC13E60_hook() {
    __asm {
        pushad
        mov eax, dword ptr [esp + 0x24]
        or eax, 1
        mov dword ptr [esp + 0x24], eax
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diagC13E60_log
        add esp, 8
        popad
        jmp dword ptr [g_c13e6Tramp]
    }
}
// B2c-37: DD9D60 gate diagnostic (blob-pick -> register gate).
static BYTE *g_dd9dTramp = NULL;
static void diagDD9D60_log(DWORD mgrArg, DWORD objArg, DWORD flagArg) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD ty = 0xFF, st = 0xFFFFFFFF, g1 = 0, netmgr = 0, chr70 = 0xFFFFFFFF, b4f = 0xFF;
    if (objArg) {
        diag_rd32(objArg + 0x22, &ty);
        diag_rd32(objArg + 0x88, &st);
    }
    g1 = *(DWORD *)0x13DFE4C;
    netmgr = *(DWORD *)0x13DFDB0;
    {
        DWORD nm = *(DWORD *)0x13DAAD0, chr = 0, chr3c = 0;
        if (nm) diag_rd32(nm + 0xB4F, &b4f);
        diag_rd32(0x13DFC64, &chr);
        if (chr && diag_rd32(chr + 0x3C, &chr3c) && chr3c) diag_rd32(chr3c + 0x70, &chr70);
    }
    logf("DIAGDD9D60 #%d mgr=%08X obj=%08X type22=%d state88=%08X flag=%d g13DFE4C=%08X netB4F=%02X chr70=%08X netmgr=%08X tid=%lu", n, mgrArg, objArg, (int)(ty & 0xFF), st, (int)flagArg, g1, b4f & 0xFF, chr70, netmgr, GetCurrentThreadId());
}
__declspec(naked) static void diagDD9D60_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        call diagDD9D60_log
        add esp, 12
        popad
        jmp dword ptr [g_dd9dTramp]
    }
}
// B2c-42: actor-create diagnostics (spawn visibility gate G8).
static BYTE *g_d5d68Tramp = NULL;
static BYTE *g_tmplTramp = NULL;
static BYTE *g_d5d2Tramp = NULL;
static void diagD5D680_log(DWORD actorId, DWORD vecPtr, DWORD pairPtr) {
    static int n = 0;
    static int m = 0;
    if (actorId == 0x64 || actorId == 0x76) {
        m++;
        if (m > 40) return;
        n = m;
    } else {
        n++;
        if (n > 5) return;
    }
    DWORD v0 = 0, v1 = 0, v2 = 0, v3 = 0, v4 = 0, v5 = 0, v6 = 0, v7 = 0;
    if (vecPtr) {
        diag_rd32(vecPtr, &v0);
        diag_rd32(vecPtr + 4, &v1);
        diag_rd32(vecPtr + 8, &v2);
        diag_rd32(vecPtr + 0xC, &v3);
        diag_rd32(vecPtr + 0x10, &v4);
        diag_rd32(vecPtr + 0x14, &v5);
        diag_rd32(vecPtr + 0x18, &v6);
        diag_rd32(vecPtr + 0x1C, &v7);
    }
    DWORD p0 = 0, p1 = 0, p2 = 0, p3 = 0, p4 = 0, p5 = 0, p6 = 0, p7 = 0;
    if (pairPtr) {
        diag_rd32(pairPtr, &p0);
        diag_rd32(pairPtr + 4, &p1);
        diag_rd32(pairPtr + 8, &p2);
        diag_rd32(pairPtr + 0xC, &p3);
        diag_rd32(pairPtr + 0x10, &p4);
        diag_rd32(pairPtr + 0x14, &p5);
        diag_rd32(pairPtr + 0x18, &p6);
        diag_rd32(pairPtr + 0x1C, &p7);
    }
    logf("DIAGD5D680 #%d actorId=%08X vec=%08X vecDwords=%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X pair=%08X pairDwords=%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X tid=%lu", n, actorId, vecPtr, v0, v1, v2, v3, v4, v5, v6, v7, pairPtr, p0, p1, p2, p3, p4, p5, p6, p7, GetCurrentThreadId());
}
__declspec(naked) static void diagD5D680_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x20]
        call diagD5D680_log
        add esp, 12
        popad
        jmp dword ptr [g_d5d68Tramp]
    }
}
static void diag996D60_log(DWORD ecxId, DWORD stackArg) {
    static int n = 0;
    static int m = 0;
    int match = (ecxId == 0x64 || ecxId == 0x65 || ecxId == 0x68 || ecxId == 0x6A || ecxId == 0x76 ||
                 stackArg == 0x64 || stackArg == 0x65 || stackArg == 0x68 || stackArg == 0x6A || stackArg == 0x76);
    if (match) {
        m++;
        if (m > 40) return;
        n = m;
    } else {
        n++;
        if (n > 10) return;
    }
    logf("DIAG996D60 #%d ecxId=%08X stackArg=%08X tid=%lu", n, ecxId, stackArg, GetCurrentThreadId());
}
__declspec(naked) static void diag996D60_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diag996D60_log
        add esp, 8
        popad
        jmp dword ptr [g_tmplTramp]
    }
}
static void diagD5D2E0_log(DWORD holder) {
    static int n = 0;
    n++;
    if (n > 60 && (n % 100) != 0) return;
    DWORD h4 = 0, h8 = 0;
    if (holder) {
        diag_rd32(holder + 4, &h4);
        diag_rd32(holder + 8, &h8);
    }
    logf("DIAGD5D2E0 #%d holder=%08X holder4=%08X holder8=%08X tid=%lu", n, holder, h4, h8, GetCurrentThreadId());
}
__declspec(naked) static void diagD5D2E0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diagD5D2E0_log
        add esp, 4
        popad
        jmp dword ptr [g_d5d2Tramp]
    }
}
// B2c-50: placer summon-execute success entry (0xD56110 fires only after 6FF870 verify passes).
static BYTE *g_d5611Tramp = NULL;
static volatile LONG g_d56110Seen = 0;  // B2c-55: set by diagD56110_log; gates 720780 logging
static DWORD g_d5611Ret = 0;  // B2c-67: exit-hook result capture
static DWORD g_snapF0 = 0, g_snapF4 = 0, g_snapHolder = 0;  // B2c-85: pre-D56110 holder snapshot
static int vtbl_plausible(DWORD obj);  // fwd
static int sess_state_call(DWORD obj);  // fwd (defined with B2c-70 diags)
static volatile LONG g_dcc250Count = 0;  // B2c-68: spawn attempts reaching DCC250
__declspec(naked) static void phantom_spawn490_call(DWORD temp, DWORD holder) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x14]
        mov edx, dword ptr [esp + 0x14]
        mov esi, dword ptr [esp + 0x18]
        mov eax, 0x00DCC490
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
__declspec(naked) static void phantom_spawn4f0_call(DWORD temp, DWORD holder) {
    __asm {
        push esi
        push edi
        push ebx
        push ebp
        mov ecx, dword ptr [esp + 0x14]
        mov edx, dword ptr [esp + 0x14]
        mov esi, dword ptr [esp + 0x18]
        mov eax, 0x00DCC4F0
        call eax
        pop ebp
        pop ebx
        pop edi
        pop esi
        ret
    }
}
static void phantom_after_d56110(DWORD gmgr, DWORD retEax) {
    static int n = 0;
    n++;
    if (n > 5) return;
    InterlockedExchange(&g_d56110Seen, 1);
    DWORD gm94 = 0xFFFFFFFF;
    if (gmgr) diag_rd32(gmgr + 0x94, &gm94);
    logf("DIAGD56110 #%d ret=%02X gmgr94=%d tid=%lu", n, retEax & 0xFF, (int)(gm94 & 0xFF), GetCurrentThreadId());
    if (!gmgr || (retEax & 0xFF) != 1) return;
    {  // B2c-85: restore holder f0/f4 if D56110's 7042B0 swap installed garbage session objs (posfloat-as-vtbl tick crash)
        DWORD holder = gmgr + 4, cf0 = 0, cf4 = 0xFFFFFFFF;
        diag_rd32(holder, &cf0);
        diag_rd32(holder + 4, &cf4);
        int ok0 = vtbl_plausible(cf0), ok4 = vtbl_plausible(cf4);
        logf("HOLDER-CHECK holder=%08X f0=%08X ok0=%d f4=%08X ok4=%d snapF0=%08X snapF4=%08X", holder, cf0, ok0, cf4, ok4, g_snapF0, g_snapF4);
        if ((!ok0 || !ok4) && g_snapHolder == holder) {
            __try {
                *(DWORD *)(ULONG_PTR)holder = g_snapF0;
                *(DWORD *)(ULONG_PTR)(holder + 4) = g_snapF4;
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
            logf("HOLDER-RESTORE f0=%08X f4=%08X (was %08X/%08X)", g_snapF0, g_snapF4, cf0, cf4);
        }
    }
    DWORD temp = gmgr + 0x2C;
    DWORD kind = 0;
    diag_rd32(temp + 0x70, &kind);
    DWORD blkOff = (kind == 1) ? 0x274 : (kind == 2) ? 0x28C : (kind == 3) ? 0x2A4 : 0;
    DWORD blkPtr = 0, actorIdC = 0xFFFFFFFF, actorId8 = 0xFFFFFFFF;
    if (blkOff) {
        diag_rd32(temp + blkOff + 8, &blkPtr);
        if (blkPtr) {
            diag_rd32(blkPtr + 0xC, &actorIdC);
            diag_rd32(blkPtr + 8, &actorId8);
        }
    }
    logf("PHANTOM-A temp=%08X kind=%d blkPtr=%08X actorIdC=%d actorId8=%d", temp, (int)kind, blkPtr, (int)actorIdC, (int)actorId8);
    {  // B2c-68/69: raw block dump (all kinds + global default block) with actor ids
        DWORD gptr = 0, gidC = 0xFFFFFFFF;
        diag_rd32(0x1343F08 + 8, &gptr);
        if (gptr) diag_rd32(gptr + 0xC, &gidC);
        DWORD offs[3] = {0x274, 0x28C, 0x2A4};
        DWORD kp[3] = {0, 0, 0};
        int kidC[3] = {-1, -1, -1};
        for (int i = 0; i < 3; i++) {
            diag_rd32(temp + offs[i] + 8, &kp[i]);
            DWORD v = 0xFFFFFFFF;
            if (kp[i] && diag_rd32(kp[i] + 0xC, &v)) kidC[i] = (int)v;
        }
        logf("PHANTOM-A blocks k1=%08X(idC=%d) k2=%08X(idC=%d) k3=%08X(idC=%d) global8=%08X globalActorIdC=%d", kp[0], kidC[0], kp[1], kidC[1], kp[2], kidC[2], gptr, (int)gidC);
    }
    // B2c-79: spawn via proven sign path (DDA650) with 4 fake copies (types 0/2/7/10 -> templates 0x64/0x65/0x68/0x6A)
    DWORD px = g_capPosX, py = g_capPosY, pz = g_capPosZ, pa = g_capAng;
    if (g_signCopyObj && !px && !py && !pz) {
        diag_rd32(g_signCopyObj + 8, &px);
        diag_rd32(g_signCopyObj + 0xC, &py);
        diag_rd32(g_signCopyObj + 0x10, &pz);
        diag_rd32(g_signCopyObj + 0x14, &pa);
    }
    logf("PHANTOM-C posSrc cap=%08X/%08X/%08X/%08X signCopy=%08X", g_capPosX, g_capPosY, g_capPosZ, g_capAng, g_signCopyObj);
    // B2c-83 FROZEN: spawn attempts removed (fake-copy inserts poison session tick -> posfloat jump crash). Log only.
    logf("PHANTOM-FROZEN skip spawn (temp kind=%d capPos=%08X/%08X/%08X)", (int)kind, px, py, pz);
    // B2c-118: B2c-110 clone/DCC490 call removed (DCC490 is a position setter, not a spawn).
    logf("PHANTOM-CLONE-DISABLED (B2c-118)");
}
static void holder_snap(DWORD gmgr) {
    g_snapHolder = gmgr ? gmgr + 4 : 0;
    g_snapF0 = 0;
    g_snapF4 = 0;
    if (g_snapHolder) {
        diag_rd32(g_snapHolder, &g_snapF0);
        diag_rd32(g_snapHolder + 4, &g_snapF4);
    }
    logf("HOLDER-SNAP holder=%08X f0=%08X f4=%08X (pre-D56110)", g_snapHolder, g_snapF0, g_snapF4);
}
static int vtbl_plausible(DWORD obj) {
    if (!obj) return 1;  // null slot is safe (tick skips)
    DWORD vt = 0, fn4 = 0;
    if (!diag_rd32(obj, &vt)) return 0;
    if (vt < 0x1000000 || vt >= 0x1400000) return 0;
    if (!diag_rd32(vt + 4, &fn4)) return 0;
    return (fn4 >= 0x400000 && fn4 < 0x1400000) ? 1 : 0;
}
__declspec(naked) static void diagD56110_hook() {  // B2c-85: snapshot holder, call original, then validate/restore
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call holder_snap
        add esp, 4
        mov ecx, dword ptr [esp + 0x18]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        mov eax, dword ptr [g_d5611Tramp]
        call eax
        mov dword ptr [g_d5611Ret], eax
        push dword ptr [g_d5611Ret]
        push dword ptr [esp + 0x28]
        call phantom_after_d56110
        add esp, 8
        popad
        mov eax, dword ptr [g_d5611Ret]
        ret 8
    }
}
// B2c-51: placer connect gates (703AE0 -> 71BB00/720B80 -> 709C00).
static BYTE *g_703aeTramp = NULL;
static BYTE *g_71bbTramp = NULL;
static BYTE *g_709cTramp = NULL;
static BYTE *g_720bTramp = NULL;
static void diag703AE0_log(DWORD holder) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD f0 = 0, f4 = 0, f8 = 0;
    if (holder) {
        diag_rd32(holder, &f0);
        diag_rd32(holder + 4, &f4);
        diag_rd32(holder + 8, &f8);
    }
    logf("DIAG703AE0 #%d holder=%08X f0=%08X f4=%08X f8=%08X tid=%lu", n, holder, f0, f4, f8, GetCurrentThreadId());
}
__declspec(naked) static void diag703AE0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag703AE0_log
        add esp, 4
        popad
        jmp dword ptr [g_703aeTramp]
    }
}
static void diag71BB00_log(DWORD obj) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD f28 = 0xFF, f8c = 0xFFFFFFFF, f90 = 0xFF, f98 = 0;
    if (obj) {
        diag_rd32(obj + 0x28, &f28);
        diag_rd32(obj + 0x8C, &f8c);
        diag_rd32(obj + 0x90, &f90);
        diag_rd32(obj + 0x98, &f98);
    }
    logf("DIAG71BB00 #%d obj=%08X f28=%02X f8C=%08X f90=%02X f98=%08X tid=%lu", n, obj, f28 & 0xFF, f8c, f90 & 0xFF, f98, GetCurrentThreadId());
}
__declspec(naked) static void diag71BB00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag71BB00_log
        add esp, 4
        popad
        jmp dword ptr [g_71bbTramp]
    }
}
static void diag709C00_log(DWORD obj) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD f28 = 0xFF, f8c = 0xFFFFFFFF, f90 = 0xFF;
    if (obj) {
        diag_rd32(obj + 0x28, &f28);
        diag_rd32(obj + 0x8C, &f8c);
        diag_rd32(obj + 0x90, &f90);
    }
    logf("DIAG709C00 #%d obj=%08X f28=%02X f8C=%08X f90=%02X tid=%lu", n, obj, f28 & 0xFF, f8c, f90 & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag709C00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag709C00_log
        add esp, 4
        popad
        jmp dword ptr [g_709cTramp]
    }
}
static void diag720B80_log(DWORD obj) {
    static int n = 0;
    n++;
    if (obj) g_placerBObj = obj;
    if (n > 20) return;
    DWORD f134 = 0;
    if (obj) diag_rd32(obj + 0x134, &f134);
    logf("DIAG720B80 #%d obj=%08X f134=%08X tid=%lu", n, obj, f134, GetCurrentThreadId());
}
__declspec(naked) static void diag720B80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag720B80_log
        add esp, 4
        popad
        jmp dword ptr [g_720bTramp]
    }
}
// B2c-53: connect enqueue (732A40) + sibling callback entry (703B80).
static BYTE *g_732aTramp = NULL;
static BYTE *g_703bTramp = NULL;
static DWORD g_sessRetEax = 0;  // B2c-63: exit-hook result capture
static void sessconn_after_log(DWORD retEax, DWORD connArg) {
    DWORD connObj = 0, mode = 0;
    if (connArg) diag_rd32(connArg, &connObj);  // arg is &local connectobj ptr (732AE0 lea edx,[esp+8])
    if (connObj) diag_rd32(connObj + 0x1C, &mode);
    if ((mode == 8 || mode == 9) && (retEax & 0xFF) == 1) {
        logf("SESSCONN enqueued mode=%d conn=%08X ret=%02X tid=%lu", (int)mode, connObj, retEax & 0xFF, GetCurrentThreadId());
        g_connWatch = connObj; g_connWatchStart = GetTickCount(); g_connWatchLast = 0;  // B2c-121
        if (InterlockedCompareExchange(&g_sessSentOnce, 1, 0) == 0) {
            BYTE wire[4 + 0x3C];
            wire[0] = 'X';
            wire[1] = 3;
            wire[2] = 0x3C;
            wire[3] = 0;
            DWORD okc = 0;
            __try {
                memcpy(wire + 4, (void *)(ULONG_PTR)(connObj + 0x68), 0x3C);
                okc = 0;  // B2c-127: synthetic type3 DISABLED (see VEH path); never sent
            } __except (EXCEPTION_EXECUTE_HANDLER) { okc = 0; }
            int sent = -1;
            if (okc) {
                __try {
                    if (g_sessSock == INVALID_SOCKET) g_sessSock = socket(AF_INET, SOCK_DGRAM, 0);
                    if (g_sessSock != INVALID_SOCKET) {
                        sockaddr_in dst;
                        memset(&dst, 0, sizeof(dst));
                        dst.sin_family = AF_INET;
                        dst.sin_addr = g_peerIp;
                        dst.sin_port = htons((WORD)(g_peerPort + 2));
                        sent = sendto(g_sessSock, (const char *)wire, (int)sizeof(wire), 0, (sockaddr *)&dst, sizeof(dst));
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) { sent = -1; }
            }
            logf("SESSCONN synthetic type3 SUPPRESSED (B2c-127) conn=%08X mode=%d sent=%d peerPort=%u tid=%lu", connObj, (int)mode, sent, (unsigned)g_peerPort, GetCurrentThreadId());
        }
    }
}
static int sessconn_precheck(DWORD connArg) {  // B2c-77: 1 = suppress original enqueue (mode8/9 connectobj crashes session tick ~60s later)
    DWORD connObj = 0, mode = 0;
    if (connArg) diag_rd32(connArg, &connObj);
    if (connObj) diag_rd32(connObj + 0x1C, &mode);
    return (mode == 8 || mode == 9) ? 1 : 0;
}
__declspec(naked) static void diag732A40_hook() {  // B2c-84: suppression REMOVED (broke session list count -> tick crash); always call original
    __asm {
        pushad
        mov ecx, dword ptr [esp + 0x18]
        push dword ptr [esp + 0x24]
        mov eax, dword ptr [g_732aTramp]
        call eax
        mov dword ptr [g_sessRetEax], eax
        push dword ptr [esp + 0x24]
        push dword ptr [g_sessRetEax]
        call sessconn_after_log
        add esp, 8
        popad
        mov eax, dword ptr [g_sessRetEax]
        ret 4
    }
}
static void diag703B80_log(DWORD holder) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD f0 = 0, f4 = 0, f8 = 0;
    if (holder) {
        diag_rd32(holder, &f0);
        diag_rd32(holder + 4, &f4);
        diag_rd32(holder + 8, &f8);
    }
    logf("DIAG703B80 #%d holder=%08X f0=%08X f4=%08X f8=%08X tid=%lu", n, holder, f0, f4, f8, GetCurrentThreadId());
}
__declspec(naked) static void diag703B80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag703B80_log
        add esp, 4
        popad
        jmp dword ptr [g_703bTramp]
    }
}
// B2c-54: connect-object ctor entry (720B80 alloc success iff this fires after D56110).
static BYTE *g_72078Tramp = NULL;
static void diag720780_log(DWORD obj) {
    static int n = 0;
    n++;
    if (!g_d56110Seen && n > 3) return;  // B2c-55: boot matchmaking floods this ctor; only post-summon calls matter
    if (n > 40) return;
    logf("DIAG720780 #%d obj=%08X postSummon=%d tid=%lu", n, obj, (int)g_d56110Seen, GetCurrentThreadId());
}
__declspec(naked) static void diag720780_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag720780_log
        add esp, 4
        popad
        jmp dword ptr [g_72078Tramp]
    }
}
// B2c-119: natural accept chain diagnostics (D551F0 -> 703B80 -> 722EB0/71BBD0 -> 709CE0/709C00).
// B2c-124: 75xxxx session tick diagnostics (calls 71FD80 mark helper).
static BYTE *g_750ecTramp = NULL;
static void diag750EC0_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD sub = 0, f88 = 0xFFFFFFFF, cnt = 0xFFFFFFFF;
    if (ecxReg && diag_rd32(ecxReg + 0xA8, &sub) && sub) {
        diag_rd32(sub + 0x88, &f88);
        diag_rd32(sub + 0x18, &cnt);
    }
    logf("DIAG750EC0 #%d obj=%08X subA8=%08X f88=%d cnt=%d tid=%lu", n, ecxReg, sub, (int)f88, (int)cnt, GetCurrentThreadId());
}
__declspec(naked) static void diag750EC0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag750EC0_log
        add esp, 4
        popad
        jmp dword ptr [g_750ecTramp]
    }
}
// B2c-122: connectobj processor diagnostics (71FD80 tick helper / 71FE10 dispatch / 732E00 execute).
static DWORD conn_head_mode(DWORD ecxReg) {
    DWORD L = 0, node = 0, conn = 0, mode = 0xFFFFFFFF;
    if (!ecxReg) return mode;
    if (diag_rd32(ecxReg + 0x14, &L) && L && diag_rd32(L, &node) && node && diag_rd32(node + 8, &conn) && conn) diag_rd32(conn + 0x1C, &mode);
    return mode;
}
static BYTE *g_71fd8Tramp = NULL;
static void diag71FD80_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    if (n > 80) return;
    DWORD cnt = 0xFFFFFFFF, f88 = 0xFFFFFFFF, bbe = 0xFF, b49 = 0xFF, headMode = conn_head_mode(ecxReg);
    if (ecxReg) {
        diag_rd32(ecxReg + 0x18, &cnt);
        diag_rd32(ecxReg + 0x88, &f88);
        diag_rd32(ecxReg + 0xBE, &bbe);
        diag_rd32(ecxReg + 0x49, &b49);
    }
    logf("DIAG71FD80 #%d sessObj=%08X cnt=%d headMode=%d f88=%d bBE=%02X b49=%02X tid=%lu", n, ecxReg, (int)cnt, (int)headMode, (int)f88, bbe & 0xFF, b49 & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71FD80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag71FD80_log
        add esp, 4
        popad
        jmp dword ptr [g_71fd8Tramp]
    }
}
static BYTE *g_71fe1Tramp = NULL;
static void diag71FE10_log(DWORD ecxReg, DWORD retAddr) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD cnt = 0xFFFFFFFF, f88 = 0xFFFFFFFF, bbe = 0xFF, headMode = conn_head_mode(ecxReg);
    if (ecxReg) {
        diag_rd32(ecxReg + 0x18, &cnt);
        diag_rd32(ecxReg + 0x88, &f88);
        diag_rd32(ecxReg + 0xBE, &bbe);
    }
    logf("DIAG71FE10 #%d ret=%08X sessObj=%08X cnt=%d headMode=%d f88=%d bBE=%02X tid=%lu", n, retAddr, ecxReg, (int)cnt, (int)headMode, (int)f88, bbe & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag71FE10_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag71FE10_log
        add esp, 8
        popad
        jmp dword ptr [g_71fe1Tramp]
    }
}
static BYTE *g_732e0Tramp = NULL;
static void diag732E00_log(DWORD ecxReg) {  // B2c-127: ecx is a conn obj; sess at +0x54, state +0x50, flags +0x85/+0x86, mode +0xB0, wait-state +0xB4
    static int n = 0;
    n++;
    if (n > 200 && (n % 100) != 0) return;
    DWORD f50 = 0xFFFFFFFF, f85 = 0xFF, f86 = 0xFF, fB0 = 0xFFFFFFFF, fB4 = 0xFFFFFFFF, cid80 = 0, sess = 0, sf88 = 0xFFFFFFFF, sbe = 0xFF;
    if (ecxReg) {
        diag_rd32(ecxReg + 0x50, &f50);
        diag_rd32(ecxReg + 0x85, &f85);
        diag_rd32(ecxReg + 0x86, &f86);
        diag_rd32(ecxReg + 0xB0, &fB0);
        diag_rd32(ecxReg + 0xB4, &fB4);
        diag_rd32(ecxReg + 0x80, &cid80);
        diag_rd32(ecxReg + 0x54, &sess);
        if (sess) {
            diag_rd32(sess + 0x88, &sf88);
            diag_rd32(sess + 0xBE, &sbe);
        }
    }
    logf("DIAG732E00 #%d conn=%08X sess=%08X sf88=%d sBE=%02X c50=%d c85=%02X c86=%02X cB0=%d cB4=%d cid80=%08X tid=%lu", n, ecxReg, sess, (int)sf88, sbe & 0xFF, (int)f50, f85 & 0xFF, f86 & 0xFF, (int)fB0, (int)fB4, cid80, GetCurrentThreadId());
}
__declspec(naked) static void diag732E00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag732E00_log
        add esp, 4
        popad
        jmp dword ptr [g_732e0Tramp]
    }
}
// B2c-127: natural session-connect path tracing (READ-ONLY entry logs; synthetic type3 disabled).
// IDs: 1=721540 disp, 2=720E80, 3=71EA80, 4=72FD90, 5=72FC00, 6=72F9A0, 7=72F7F0, 8=72F5E0,
// 9=72EFE0, 10=72E1B0, 11=72DAA0, 12=72D2B0, 13=7201C0, 14=72DE10, 15=72CEE0, 16=72B3C0,
// 17=72DB50, 18=72D4B0, 19=71E350, 20=71EAD0, 21=71EBD0, 22=71ECB0, 23=7326E0, 24=72FE50,
// 25=72CCD0, 26=72D370, 27=72D3F0. Args via diag127_entry(id,sess,a1,a2,ret); 744660 separate.
static BYTE *g_i127_721540Tramp = NULL;
static BYTE *g_i127_720E80Tramp = NULL;
static BYTE *g_i127_71EA80Tramp = NULL;
static BYTE *g_i127_72FD90Tramp = NULL;
static BYTE *g_i127_72FC00Tramp = NULL;
static BYTE *g_i127_72F9A0Tramp = NULL;
static BYTE *g_i127_72F7F0Tramp = NULL;
static BYTE *g_i127_72F5E0Tramp = NULL;
static BYTE *g_i127_72EFE0Tramp = NULL;
static BYTE *g_i127_72E1B0Tramp = NULL;
static DWORD diag127_sess_ctx(DWORD sess) {
    DWORD L = 0, node = 0, ctx = 0;
    if (sess && diag_rd32(sess + 0x14, &L) && L && diag_rd32(L, &node) && node) diag_rd32(node + 8, &ctx);
    return ctx;
}
static void diag127_blob(const char *tag, DWORD blob) {
    DWORD x0 = 0, x1 = 0, x2 = 0, x3 = 0, x4 = 0, x5 = 0, x6 = 0;
    if (!blob) return;
    diag_rd32(blob, &x0); diag_rd32(blob + 4, &x1); diag_rd32(blob + 0x10, &x2); diag_rd32(blob + 0x14, &x3);
    diag_rd32(blob + 0x18, &x4); diag_rd32(blob + 0x1C, &x5); diag_rd32(blob + 0x20, &x6);
    logf("%s blob=%08X kid0=%08X kid1=%08X ina=%08X portW=%08X key0=%08X key1=%08X +20=%08X tid=%lu",
         tag, blob, (unsigned)x0, (unsigned)x1, (unsigned)x2, (unsigned)x3, (unsigned)x4, (unsigned)x5, (unsigned)x6, GetCurrentThreadId());
}
static void diag127_entry(DWORD id, DWORD sess, DWORD a1, DWORD a2, DWORD ret) {
    static int counts[96];
    static DWORD rep23Sess = 0, rep23A1 = 0;
    static int rep23 = 0;
    DWORD origObj = sess;
    int isConnObj = 0;
    if (id == 23) {  // 7326E0 schedule filter: only handlers that matter for the join/connect state machines
        int keep = 0;
        switch (a1) {
            case 0x72FC00: case 0x72F9A0: case 0x72F7F0: case 0x72F5E0: case 0x72EFE0: case 0x72E1B0:
            case 0x72DAA0: case 0x72D2B0: case 0x7201C0: case 0x72CEE0: case 0x72CCD0: case 0x72D370:
            case 0x72D3F0: case 0x72FE50: case 0x71EA80: case 0x71E970: case 0x71E940: case 0x71E8F0:
            case 0x72F6C0: case 0x72F4D0: case 0x72EEF0: case 0x72EE50: case 0x72E9D0: case 0x72ABA0:
            case 0x71FCA0: case 0x71F0C0: case 0x71FE10: case 0x720270: case 0x720360: case 0x71FEE0:
            case 0x745B50: case 0x745980: case 0x72C8B0: case 0x72DB50: case 0x72DE10: case 0x71E2B0:
            case 0x71E210: case 0x720070: case 0x720120: case 0x72F830: case 0x72F490: case 0x72FD90:
            // B2c-129 expanded keep-list
            case 0x72E640: case 0x72E3D0: case 0x72EAE0: case 0x72F900: case 0x72DCF0: case 0x72C940:
            case 0x72C7C0: case 0x72C2D0: case 0x72C3D0: case 0x744AD0: case 0x745AB0: case 0x7334A0:
            case 0x7330B0: case 0x745A50: case 0x745A10: case 0x72DF30: case 0x733130: case 0x733050:
            case 0x732F90: case 0x732EB0: case 0x7330E0: case 0x733210: case 0x733280: case 0x745820:
            case 0x745C20: case 0x745790: case 0xA7B280: case 0x72DFA0: case 0x72ABF0: case 0x72FB80:
            case 0x72FDC0: case 0x71FCD0: case 0x72FE20: case 0x72E000: case 0x72E480:
                keep = 1; break;
            default: break;
        }
        if (!keep) return;
        if (sess == rep23Sess && a1 == rep23A1) {
            rep23++;
            if (rep23 > 10 && (rep23 % 100) != 0) return;
        } else {
            rep23Sess = sess;
            rep23A1 = a1;
            rep23 = 0;
        }
    }
    if (id >= 96) return;
    int n = ++counts[id];
    const char *tag = "DIAG127?";
    if (id == 1) tag = "DIAG721540";
    else if (id == 2) tag = "DIAG720E80";
    else if (id == 3) tag = "DIAG71EA80";
    else if (id == 4) tag = "DIAG72FD90";
    else if (id == 5) tag = "DIAG72FC00";
    else if (id == 6) tag = "DIAG72F9A0";
    else if (id == 7) tag = "DIAG72F7F0";
    else if (id == 8) tag = "DIAG72F5E0";
    else if (id == 9) tag = "DIAG72EFE0";
    else if (id == 10) tag = "DIAG72E1B0";
    else if (id == 11) tag = "DIAG72DAA0";
    else if (id == 12) tag = "DIAG72D2B0";
    else if (id == 13) tag = "DIAG7201C0";
    else if (id == 14) tag = "DIAG72DE10";
    else if (id == 15) tag = "DIAG72CEE0";
    else if (id == 16) tag = "DIAG72B3C0";
    else if (id == 17) tag = "DIAG72DB50";
    else if (id == 18) tag = "DIAG72D4B0";
    else if (id == 19) tag = "DIAG71E350";
    else if (id == 20) tag = "DIAG71EAD0";
    else if (id == 21) tag = "DIAG71EBD0";
    else if (id == 22) tag = "DIAG71ECB0";
    else if (id == 23) tag = "DIAG7326E0";
    else if (id == 24) tag = "DIAG72FE50";
    else if (id == 25) tag = "DIAG72CCD0";
    else if (id == 26) tag = "DIAG72D370";
    else if (id == 27) tag = "DIAG72D3F0";
    else if (id == 28) tag = "DIAG71E970";
    else if (id == 29) tag = "DIAG72EEF0";
    else if (id == 30) tag = "DIAG744B90";
    else if (id == 31) tag = "DIAG744CF0";
    else if (id == 32) tag = "DIAG744DD0";
    else if (id == 33) tag = "DIAG745060";  // B2c-128
    else if (id == 34) tag = "DIAG72E640";  // B2c-129
    else if (id == 35) tag = "DIAG72E3D0";
    else if (id == 36) tag = "DIAG72EAE0";
    else if (id == 37) tag = "DIAG72F900";
    else if (id == 38) tag = "DIAG72DCF0";
    else if (id == 39) tag = "DIAG72C940";
    else if (id == 40) tag = "DIAG72C7C0";
    else if (id == 41) tag = "DIAG72C2D0";
    else if (id == 42) tag = "DIAG72C3D0";
    else if (id == 43) tag = "DIAG744AD0";
    else if (id == 44) tag = "DIAG72DF30";
    else if (id == 45) tag = "DIAG72F6C0";
    else if (id == 46) tag = "DIAG72F4D0";
    else if (id == 47) tag = "DIAG72B250";  // B2c-130
    else if (id == 48) tag = "DIAG72B4B0";
    else if (id == 49) tag = "DIAG72EC60";
    else if (id == 50) tag = "DIAG72ED10";
    // B2c-129: smart 72EEF0 transition / exit-reason capture
    DWORD e10c = 0, e110 = 0, e7c = 0, e80 = 0, e14 = 0, eBeg = 0, eEnd = 0;
    DWORD c85Conn = 0, c85Id = 0xFFFFFFFF;
    int eefOut = 0, forceLog29 = 0;
    if (id == 29 && sess > 0x10000 && sess < 0x7FFF0000) {
        static DWORD prevSess = 0, prev10c = 0xFFFFFFFF, prev110 = 0xFFFFFFFF, prevC85 = 0xFFFFFFFF, prevC85Id = 0xFFFFFFFF;
        static int prevOut = -1;
        diag_rd32(sess + 0x10C, &e10c);
        diag_rd32(sess + 0x110, &e110);
        diag_rd32(sess + 0x7C, &e7c);
        diag_rd32(sess + 0x80, &e80);
        diag_rd32(sess + 0x14, &e14);
        diag_rd32(sess + 0x5C, &eBeg);
        diag_rd32(sess + 0x60, &eEnd);
        if (eBeg > 0x10000 && eBeg < 0x7FFF0000 && eEnd >= eBeg) {
            int maxScan = (int)((eEnd - eBeg) / 4);
            if (maxScan > 8) maxScan = 8;
            for (int i = 0; i < maxScan; i++) {
                DWORD cp = 0, b84 = 0;
                if (diag_rd32(eBeg + (DWORD)(i * 4), &cp) && cp > 0x10000 && cp < 0x7FFF0000) {
                    if (diag_rd32(cp + 0x84, &b84) && (((b84 >> 8) & 0xFF) != 0)) {
                        c85Conn = cp;
                        diag_rd32(cp + 0x80, &c85Id);
                        break;
                    }
                }
            }
        }
        if (e10c == 0) eefOut = 1;
        else if (c85Conn == 0) eefOut = 2;
        else if (c85Id != e110) eefOut = 3;
        else eefOut = 0;
        if (eefOut != 0 || sess != prevSess || e10c != prev10c || e110 != prev110 ||
            c85Conn != prevC85 || c85Id != prevC85Id || eefOut != prevOut) {
            forceLog29 = 1;
            prevSess = sess; prev10c = e10c; prev110 = e110;
            prevC85 = c85Conn; prevC85Id = c85Id; prevOut = eefOut;
        }
    }
    if ((id == 1 || id == 6) && n > 200 && (n % 100) != 0) return;
    if ((id == 28 || id == 44) && n > 80 && (n % 100) != 0) return;  // B2c-128/129: tick-cap
    if (id == 29 && !forceLog29 && n > 80 && (n % 100) != 0) return;
    if (id == 23) {
        if (n > 1000 && (n % 100) != 0) return;
    } else if (!forceLog29 && n > 400 && (n % 100) != 0) return;
    if (id == 23 && origObj > 0x10000 && origObj < 0x7FFF0000) {
        DWORD objVt = 0, realSess = 0;
        if (diag_rd32(origObj, &objVt) && (objVt == 0x01129218 || objVt == 0x0112880C)) {
            isConnObj = 1;
            if (diag_rd32(origObj + 0x54, &realSess) && realSess > 0x10000 && realSess < 0x7FFF0000)
                sess = realSess;
        }
    }
    DWORD f88 = 0xFFFFFFFF, bbe = 0xFF, bbc = 0xFF, b2ed = 0xFF, f2e0 = 0, f2e4 = 0, task = 0, user294 = 0, beg = 0, end = 0;
    DWORD ctx = 0, ctx1c = 0xFFFFFFFF, ctx20 = 0, ctxcb = 0xFF;
    int cb4[4] = {-1, -1, -1, -1};
    int connCnt = -1;
    if (sess) {
        diag_rd32(sess + 0x88, &f88); diag_rd32(sess + 0xBE, &bbe); diag_rd32(sess + 0xBC, &bbc); diag_rd32(sess + 0x2ED, &b2ed);
        diag_rd32(sess + 0x2E0, &f2e0); diag_rd32(sess + 0x2E4, &f2e4); diag_rd32(sess + 0x2F0, &task); diag_rd32(sess + 0x294, &user294);
        diag_rd32(sess + 0x5C, &beg); diag_rd32(sess + 0x60, &end);
        if (beg && end >= beg) {
            connCnt = (int)((end - beg) / 4);
            for (int i = 0; i < 4; i++) {
                DWORD cp = 0, v = 0xFFFFFFFF;
                if (diag_rd32(beg + (DWORD)(i * 4), &cp) && cp && diag_rd32(cp + 0xB4, &v)) cb4[i] = (int)v;
            }
        }
        ctx = diag127_sess_ctx(sess);
        if (ctx) {
            diag_rd32(ctx + 0x1C, &ctx1c); diag_rd32(ctx + 0x20, &ctx20); diag_rd32(ctx + 0xCB, &ctxcb);
        }
    }
    logf("%s #%d sess=%08X ret=%08X a1=%08X a2=%08X f88=%d bBE=%02X bBC=%02X b2ED=%02X f2E0=%08X f2E4=%08X task=%08X user294=%08X conns=%d cb4=%d/%d/%d/%d ctx=%08X ctx1C=%d ctx20=%08X ctxCB=%02X tid=%lu",
         tag, n, sess, ret, a1, a2, (int)f88, bbe & 0xFF, bbc & 0xFF, b2ed & 0xFF, (unsigned)f2e0, (unsigned)f2e4, (unsigned)task, (unsigned)user294,
         connCnt, cb4[0], cb4[1], cb4[2], cb4[3], ctx, (int)ctx1c, (unsigned)ctx20, ctxcb & 0xFF, GetCurrentThreadId());
    if (isConnObj) {
        diag129_log_conn("DIAG7326E0-CONN", n, origObj, ret, a1, "sched");
    }
    // B2c-128: pattern-C fixed -> sess/a1 are now real; guard + full blob hexdumps.
    if (id == 16 && a1 > 0x10000 && a1 < 0x7FFF0000) {
        diag127_blob("DIAG72B3C0-BLOB entry+2C", a1 + 0x2C);
        if (n <= 20) diag_hexdump("DIAG72B3C0-BLOBHX", a1 + 0x2C, 0x3C);
    }
    if (id == 18 && sess > 0x10000 && sess < 0x7FFF0000) {
        diag127_blob("DIAG72D4B0-BLOB sess+298", sess + 0x298);
        if (n <= 20) diag_hexdump("DIAG72D4B0-SRCHX", sess + 0x298, 0x3C);
    }
    if (id == 18 && a1 > 0x10000 && a1 < 0x7FFF0000) {  // out buffer (gmgr+0x2C): built output visible on the 2nd call of each pair
        diag127_blob("DIAG72D4B0-OUT a1", a1);
        if (n <= 20) diag_hexdump("DIAG72D4B0-OUTHX", a1, 0x3C);
    }
    if (id == 40 && a1 > 0x10000 && a1 < 0x7FFF0000 && n <= 20) {  // B2c-129: 72C7C0 entry+0x40 XSESSION_INFO
        diag127_blob("DIAG72C7C0-BLOB entry+40", a1 + 0x40);
    }
    if (id == 29 && sess > 0x10000 && sess < 0x7FFF0000) {  // 72EEF0 wait fields + outcome + vector summary
        const char *outStr = (eefOut == 0) ? "WAIT_OK" : (eefOut == 1) ? "BRANCH_10C_ZERO" : (eefOut == 2) ? "FAIL_NO_C85_TO_720270" : "FAIL_ID_MISMATCH_TO_720270";
        DWORD vc[4] = {0, 0, 0, 0}, v85[4] = {0xFF, 0xFF, 0xFF, 0xFF}, v86[4] = {0xFF, 0xFF, 0xFF, 0xFF}, v80[4] = {0, 0, 0, 0}, va8[4] = {0, 0, 0, 0};
        int vb4[4] = {-1, -1, -1, -1};
        if (eBeg > 0x10000 && eBeg < 0x7FFF0000 && eEnd >= eBeg) {
            int vcCnt = (int)((eEnd - eBeg) / 4);
            if (vcCnt > 4) vcCnt = 4;
            for (int i = 0; i < vcCnt; i++) {
                DWORD cp = 0, b84 = 0, fv = 0xFFFFFFFF;
                if (diag_rd32(eBeg + (DWORD)(i * 4), &cp) && cp > 0x10000 && cp < 0x7FFF0000) {
                    vc[i] = cp;
                    if (diag_rd32(cp + 0x84, &b84)) { v85[i] = (b84 >> 8) & 0xFF; v86[i] = (b84 >> 16) & 0xFF; }
                    diag_rd32(cp + 0x80, &v80[i]);
                    diag_rd32(cp + 0xA8, &va8[i]);
                    if (diag_rd32(cp + 0xB4, &fv)) vb4[i] = (int)fv;
                }
            }
        }
        logf("DIAG72EEF0-EXTRA #%d sess=%08X f10C=%08X f110=%08X f7C=%08X f80=%08X f14=%08X c85Conn=%08X c85Id=%08X outcome=%s "
             "c0=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) c1=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) tid=%lu",
             n, sess, (unsigned)e10c, (unsigned)e110, (unsigned)e7c, (unsigned)e80, (unsigned)e14,
             c85Conn, (unsigned)c85Id, outStr,
             vc[0], v85[0], v86[0], (unsigned)v80[0], (unsigned)va8[0], vb4[0],
             vc[1], v85[1], v86[1], (unsigned)v80[1], (unsigned)va8[1], vb4[1],
             GetCurrentThreadId());
    }
    if (id == 1 && a1) {
        DWORD d0 = 0, d1 = 0, d2 = 0;
        diag_rd32(a1, &d0); diag_rd32(a1 + 4, &d1); diag_rd32(a1 + 8, &d2);
        logf("DIAG721540-ARG #%d a1=%08X d0=%08X d1=%08X d2=%08X tid=%lu", n, a1, (unsigned)d0, (unsigned)d1, (unsigned)d2, GetCurrentThreadId());
    }
    if (id == 14 && a1) {
        DWORD vb = 0, ve = 0;
        diag_rd32(a1 + 4, &vb); diag_rd32(a1 + 8, &ve);
        logf("DIAG72DE10-VEC #%d a1=%08X beg=%08X end=%08X tid=%lu", n, a1, vb, ve, GetCurrentThreadId());
    }
}
static BYTE *g_i127_72DAA0Tramp = NULL;
static BYTE *g_i127_72D2B0Tramp = NULL;
static BYTE *g_i127_7201C0Tramp = NULL;
static BYTE *g_i127_72DE10Tramp = NULL;
static BYTE *g_i127_72CEE0Tramp = NULL;
static BYTE *g_i127_72B3C0Tramp = NULL;
static BYTE *g_i127_72DB50Tramp = NULL;
static BYTE *g_i127_72D4B0Tramp = NULL;
__declspec(naked) static void diag127_721540_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 1
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_721540Tramp]
    }
}
__declspec(naked) static void diag127_720E80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 2
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_720E80Tramp]
    }
}
__declspec(naked) static void diag127_71EA80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 3
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_71EA80Tramp]
    }
}
__declspec(naked) static void diag127_72FD90_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 4
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72FD90Tramp]
    }
}
__declspec(naked) static void diag127_72FC00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 5
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72FC00Tramp]
    }
}
__declspec(naked) static void diag127_72F9A0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 6
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72F9A0Tramp]
    }
}
__declspec(naked) static void diag127_72F7F0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 7
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72F7F0Tramp]
    }
}
__declspec(naked) static void diag127_72F5E0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 8
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72F5E0Tramp]
    }
}
__declspec(naked) static void diag127_72EFE0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 9
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72EFE0Tramp]
    }
}
__declspec(naked) static void diag127_72E1B0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 10
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72E1B0Tramp]
    }
}
__declspec(naked) static void diag127_72DAA0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 11
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72DAA0Tramp]
    }
}
__declspec(naked) static void diag127_72D2B0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 12
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72D2B0Tramp]
    }
}
__declspec(naked) static void diag127_7201C0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 13
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_7201C0Tramp]
    }
}
__declspec(naked) static void diag127_72DE10_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 14
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72DE10Tramp]
    }
}
__declspec(naked) static void diag127_72CEE0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 15
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72CEE0Tramp]
    }
}
__declspec(naked) static void diag127_72B3C0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push dword ptr [esp + 0x2C]   ; arg2 (after 1 push: 0x28+4)
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes: 0x24+8)
        push dword ptr [esp + 0x24]   ; ecx  (after 3 pushes: 0x18+12)  [B2c-128 pattern-C fix]
        push 16
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72B3C0Tramp]
    }
}
__declspec(naked) static void diag127_72DB50_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 17
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72DB50Tramp]
    }
}
__declspec(naked) static void diag127_72D4B0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push dword ptr [esp + 0x2C]   ; arg2 (after 1 push: 0x28+4)
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes: 0x24+8)
        push dword ptr [esp + 0x24]   ; ecx  (after 3 pushes: 0x18+12)  [B2c-128 pattern-C fix]
        push 18
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72D4B0Tramp]
    }
}
static BYTE *g_i127_71E350Tramp = NULL;
static BYTE *g_i127_71EAD0Tramp = NULL;
static BYTE *g_i127_71EBD0Tramp = NULL;
static BYTE *g_i127_71ECB0Tramp = NULL;
static BYTE *g_i127_7326E0Tramp = NULL;
static BYTE *g_i127_72FE50Tramp = NULL;
static BYTE *g_i127_72CCD0Tramp = NULL;
static BYTE *g_i127_72D370Tramp = NULL;
static BYTE *g_i127_72D3F0Tramp = NULL;
static BYTE *g_i127_744660Tramp = NULL;
__declspec(naked) static void diag127_71E350_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push dword ptr [esp + 0x2C]   ; arg2 (after 1 push: 0x28+4)
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes: 0x24+8)
        push dword ptr [esp + 0x24]   ; ecx  (after 3 pushes: 0x18+12)  [B2c-128 pattern-C fix]
        push 19
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_71E350Tramp]
    }
}
__declspec(naked) static void diag127_71EAD0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 20
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_71EAD0Tramp]
    }
}
__declspec(naked) static void diag127_71EBD0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push dword ptr [esp + 0x2C]   ; arg2 (after 1 push: 0x28+4)
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes: 0x24+8)
        push dword ptr [esp + 0x24]   ; ecx  (after 3 pushes: 0x18+12)  [B2c-128 pattern-C fix]
        push 21
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_71EBD0Tramp]
    }
}
__declspec(naked) static void diag127_71ECB0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push dword ptr [esp + 0x2C]   ; arg2 (after 1 push: 0x28+4)
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes: 0x24+8)
        push dword ptr [esp + 0x24]   ; ecx  (after 3 pushes: 0x18+12)  [B2c-128 pattern-C fix]
        push 22
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_71ECB0Tramp]
    }
}
__declspec(naked) static void diag127_7326E0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 23
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_7326E0Tramp]
    }
}
__declspec(naked) static void diag127_72FE50_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 24
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72FE50Tramp]
    }
}
__declspec(naked) static void diag127_72CCD0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 25
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72CCD0Tramp]
    }
}
__declspec(naked) static void diag127_72D370_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 26
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72D370Tramp]
    }
}
__declspec(naked) static void diag127_72D3F0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 27
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i127_72D3F0Tramp]
    }
}
static void diag744660_log127(DWORD q, DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5, DWORD ret) {
    static int n = 0;
    n++;
    if (n > 200 && (n % 100) != 0) return;
    logf("DIAG744660 #%d q=%08X ret=%08X flags=%08X user=%08X maxPub=%08X maxPriv=%08X info=%08X tid=%lu",
         n, q, ret, a1, a2, a3, a4, a5, GetCurrentThreadId());
    if (a5) diag127_blob("DIAG744660-BLOB info", a5);
}
__declspec(naked) static void diag127_744660_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x38]
        push dword ptr [esp + 0x38]
        push dword ptr [esp + 0x38]
        push dword ptr [esp + 0x38]
        push dword ptr [esp + 0x38]
        push dword ptr [esp + 0x30]
        call diag744660_log127
        add esp, 28
        popad
        jmp dword ptr [g_i127_744660Tramp]
    }
}
// B2c-128: natural-connect tracing round 2 (read-only). IDs 28..33 in diag127_entry.
static BYTE *g_i128_71E970Tramp = NULL;
static BYTE *g_i128_72EEF0Tramp = NULL;
static BYTE *g_i128_744B90Tramp = NULL;
static BYTE *g_i128_744CF0Tramp = NULL;
static BYTE *g_i128_744DD0Tramp = NULL;
static BYTE *g_i128_745060Tramp = NULL;
__declspec(naked) static void diag128_71E970_hook() {  // thiscall sess
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 28
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i128_71E970Tramp]
    }
}
__declspec(naked) static void diag128_72EEF0_hook() {  // thiscall sess (host wait)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 29
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i128_72EEF0Tramp]
    }
}
__declspec(naked) static void diag128_744B90_hook() {  // ecx=queue(&sess+0x180), no stack args
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push 0                        ; a2
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes)
        mov eax, dword ptr [esp + 0x24]
        sub eax, 0x180                ; sess
        push eax
        push 30
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i128_744B90Tramp]
    }
}
__declspec(naked) static void diag128_744CF0_hook() {  // ecx=queue, arg1=src
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push 0                        ; a2
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes)
        mov eax, dword ptr [esp + 0x24]
        sub eax, 0x180                ; sess
        push eax
        push 31
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i128_744CF0Tramp]
    }
}
__declspec(naked) static void diag128_744DD0_hook() {  // ecx=queue, arg1=user294
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push 0                        ; a2
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes)
        mov eax, dword ptr [esp + 0x24]
        sub eax, 0x180                ; sess
        push eax
        push 32
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i128_744DD0Tramp]
    }
}
__declspec(naked) static void diag128_745060_hook() {  // ecx=queue, arg1=+0x2d8, arg2=+0x2dc
    __asm {
        pushad
        push dword ptr [esp + 0x20]   ; ret
        push dword ptr [esp + 0x2C]   ; arg2 (after 1 push)
        push dword ptr [esp + 0x2C]   ; arg1 (after 2 pushes)
        mov eax, dword ptr [esp + 0x24]
        sub eax, 0x180                ; sess
        push eax
        push 33
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i128_745060Tramp]
    }
}
// B2c-129: natural-connect tracing round 3 (read-only).
// Group 1: IDs 34..46 in diag127_entry.
static BYTE *g_i129_72E640Tramp = NULL;
static BYTE *g_i129_72E3D0Tramp = NULL;
static BYTE *g_i129_72EAE0Tramp = NULL;
static BYTE *g_i129_72F900Tramp = NULL;
static BYTE *g_i129_72DCF0Tramp = NULL;
static BYTE *g_i129_72C940Tramp = NULL;
static BYTE *g_i129_72C7C0Tramp = NULL;
static BYTE *g_i129_72C2D0Tramp = NULL;
static BYTE *g_i129_72C3D0Tramp = NULL;
static BYTE *g_i129_744AD0Tramp = NULL;
static BYTE *g_i129_72DF30Tramp = NULL;
static BYTE *g_i129_72F6C0Tramp = NULL;
static BYTE *g_i129_72F4D0Tramp = NULL;
__declspec(naked) static void diag129_72E640_hook() {  // Pattern B (sess, a1)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 34
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72E640Tramp]
    }
}
__declspec(naked) static void diag129_72E3D0_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 35
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72E3D0Tramp]
    }
}
__declspec(naked) static void diag129_72EAE0_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 36
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72EAE0Tramp]
    }
}
__declspec(naked) static void diag129_72F900_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 37
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72F900Tramp]
    }
}
__declspec(naked) static void diag129_72DCF0_hook() {  // Pattern C (sess, a1, a2)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 38
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72DCF0Tramp]
    }
}
__declspec(naked) static void diag129_72C940_hook() {  // Pattern C (sess, a1, a2)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 39
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72C940Tramp]
    }
}
__declspec(naked) static void diag129_72C7C0_hook() {  // Pattern B (sess, a1)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 40
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72C7C0Tramp]
    }
}
__declspec(naked) static void diag129_72C2D0_hook() {  // Pattern B (sess, a1)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 41
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72C2D0Tramp]
    }
}
__declspec(naked) static void diag129_72C3D0_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 42
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72C3D0Tramp]
    }
}
__declspec(naked) static void diag129_744AD0_hook() {  // Queue Pattern (ecx=sess+0x180, a1=flags, a2=maxPub)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        mov eax, dword ptr [esp + 0x24]
        sub eax, 0x180
        push eax
        push 43
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_744AD0Tramp]
    }
}
__declspec(naked) static void diag129_72DF30_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 44
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72DF30Tramp]
    }
}
__declspec(naked) static void diag129_72F6C0_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 45
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72F6C0Tramp]
    }
}
__declspec(naked) static void diag129_72F4D0_hook() {  // Pattern A (sess)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push 0
        push dword ptr [esp + 0x24]
        push 46
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i129_72F4D0Tramp]
    }
}
// Group 2: 8 conn hooks using diag129_log_conn.
static BYTE *g_i129_745AB0Tramp = NULL;
static BYTE *g_i129_7334A0Tramp = NULL;
static BYTE *g_i129_7330B0Tramp = NULL;
static BYTE *g_i129_745670Tramp = NULL;
static BYTE *g_i129_745700Tramp = NULL;
static BYTE *g_i129_733130Tramp = NULL;
static BYTE *g_i129_733050Tramp = NULL;
static BYTE *g_i129_732F90Tramp = NULL;
static void diag129_745AB0_log(DWORD conn, DWORD retaddr) {
    struct Slot { DWORD conn, a8, c50, l20; int n; };
    static Slot slots[4] = {};
    static int total = 0;
    total++;
    DWORD a8 = 0, c50 = 0xFFFFFFFF, l20 = 0xFF, L14 = 0, node = 0, leaf = 0;
    if (conn > 0x10000 && conn < 0x7FFF0000) {
        diag_rd32(conn + 0xA8, &a8);
        diag_rd32(conn + 0x50, &c50);
        if (diag_rd32(conn + 0x14, &L14) && L14 && diag_rd32(L14, &node) && node && diag_rd32(node + 8, &leaf) && leaf > 0x10000 && leaf < 0x7FFF0000) {
            DWORD v20 = 0;
            if (diag_rd32(leaf + 0x20, &v20)) l20 = v20 & 0xFF;
        }
    }
    Slot *s = NULL;
    for (int i = 0; i < 4; i++) if (slots[i].conn == conn) { s = &slots[i]; break; }
    if (!s) {
        for (int i = 0; i < 4; i++) if (slots[i].conn == 0) { s = &slots[i]; break; }
        if (!s) s = &slots[total & 3];
        s->conn = conn; s->a8 = 0xFFFFFFFF; s->c50 = 0xFFFFFFFF; s->l20 = 0xFF; s->n = 0;
    }
    s->n++;
    int changed = (a8 != s->a8 || c50 != s->c50 || l20 != s->l20);
    if (changed) { s->a8 = a8; s->c50 = c50; s->l20 = l20; }
    if (!changed && s->n > 50 && (s->n % 100) != 0) return;
    diag129_log_conn("DIAG745AB0", total, conn, retaddr, (DWORD)s->n, "cn");
}
__declspec(naked) static void diag129_745AB0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_745AB0_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_745AB0Tramp]
    }
}
static void diag129_7334A0_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80 && (n % 100) != 0) return;
    diag129_log_conn("DIAG7334A0", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag129_7334A0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_7334A0_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_7334A0Tramp]
    }
}
static void diag129_7330B0_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80 && (n % 100) != 0) return;
    diag129_log_conn("DIAG7330B0", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag129_7330B0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_7330B0_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_7330B0Tramp]
    }
}
static void diag129_745670_log(DWORD conn, DWORD retaddr, DWORD arg1) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG745670", n, conn, retaddr, arg1, "arg1");
}
__declspec(naked) static void diag129_745670_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diag129_745670_log
        add esp, 12
        popad
        jmp dword ptr [g_i129_745670Tramp]
    }
}
static void diag129_745700_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG745700", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag129_745700_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_745700_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_745700Tramp]
    }
}
static void diag129_733130_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80 && (n % 100) != 0) return;
    diag129_log_conn("DIAG733130", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag129_733130_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_733130_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_733130Tramp]
    }
}
static void diag129_733050_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80 && (n % 100) != 0) return;
    diag129_log_conn("DIAG733050", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag129_733050_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_733050_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_733050Tramp]
    }
}
static void diag129_732F90_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    diag129_log_conn("DIAG732F90", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag129_732F90_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag129_732F90_log
        add esp, 8
        popad
        jmp dword ptr [g_i129_732F90Tramp]
    }
}
// Group 3: 4 stack-safe post-call hooks (6FE860, 71F240, 732F10, 732F30).
static BYTE *g_i129_6FE860Tramp = NULL;
static BYTE *g_i129_71F240Tramp = NULL;
static BYTE *g_i129_732F10Tramp = NULL;
static BYTE *g_i129_732F30Tramp = NULL;
static void diag129_6FE860_post(DWORD wrapPtr, DWORD retAddr, DWORD retEax) {
    static int nConn = 0, nOther = 0;
    int isConnCaller = (retAddr >= 0x00720000 && retAddr < 0x00750000) ? 1 : 0;
    int n = 0;
    if (isConnCaller) {
        n = ++nConn;
        if (n > 120 && (n % 200) != 0) return;
    } else {
        n = ++nOther;
        if (n > 30 && (n % 500) != 0) return;
    }
    DWORD in58 = 0, xn28 = 0xFF;
    if (wrapPtr > 0x10000 && wrapPtr < 0x7FFF0000) {
        diag_rd32(wrapPtr, &in58);
        if (in58 > 0x10000 && in58 < 0x7FFF0000) {
            DWORD v28 = 0;
            if (diag_rd32(in58 + 0x28, &v28)) xn28 = v28 & 0xFF;
        }
    }
    DWORD connCand = 0;
    if (retAddr == 0x00745B81 || retAddr == 0x00745A68 || retAddr == 0x007330C2 ||
        retAddr == 0x0073325C || retAddr == 0x007457DA) {
        connCand = wrapPtr - 0x58;
    }
    logf("DIAG6FE860 #%d wrap=%08X connCand=%08X in58=%08X xn28=%02X retAl=%02X ret=%08X tid=%lu",
         n, wrapPtr, connCand, in58, xn28, retEax & 0xFF, retAddr, GetCurrentThreadId());
}
__declspec(naked) static void diag129_6FE860_hook() {
    __asm {
        push ecx
        push dword ptr [esp + 4]
        call dword ptr [g_i129_6FE860Tramp]
        pushad
        push eax
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x2C]
        call diag129_6FE860_post
        add esp, 12
        popad
        lea esp, [esp + 8]
        ret
    }
}
static void diag129_71F240_post(DWORD sess, DWORD retAddr, DWORD retConn) {
    static int n = 0;
    static DWORD prevSess = 0, prevRetConn = 0xFFFFFFFF, prevRet80 = 0xFFFFFFFF, prev110 = 0xFFFFFFFF;
    static int prevCnt = -999;
    n++;
    DWORD s10c = 0, s110 = 0, beg = 0, end = 0, retId80 = 0xFFFFFFFF;
    int cnt = -1;
    if (sess > 0x10000 && sess < 0x7FFF0000) {
        diag_rd32(sess + 0x10C, &s10c);
        diag_rd32(sess + 0x110, &s110);
        diag_rd32(sess + 0x5C, &beg);
        diag_rd32(sess + 0x60, &end);
        if (beg && end >= beg) cnt = (int)((end - beg) / 4);
    }
    if (retConn > 0x10000 && retConn < 0x7FFF0000) diag_rd32(retConn + 0x80, &retId80);
    int match = (retConn != 0 && retId80 == s110) ? 1 : 0;
    int changed = (sess != prevSess || retConn != prevRetConn || retId80 != prevRet80 || s110 != prev110 || cnt != prevCnt);
    if (changed) { prevSess = sess; prevRetConn = retConn; prevRet80 = retId80; prev110 = s110; prevCnt = cnt; }
    if (!changed && retConn != 0 && match && n > 50 && (n % 100) != 0) return;
    DWORD vc[4] = {0, 0, 0, 0}, v85[4] = {0xFF, 0xFF, 0xFF, 0xFF}, v86[4] = {0xFF, 0xFF, 0xFF, 0xFF}, v80[4] = {0, 0, 0, 0}, va8[4] = {0, 0, 0, 0};
    int vb4[4] = {-1, -1, -1, -1};
    if (beg > 0x10000 && beg < 0x7FFF0000 && cnt > 0) {
        int lim = cnt > 4 ? 4 : cnt;
        for (int i = 0; i < lim; i++) {
            DWORD cp = 0, b84 = 0, fv = 0xFFFFFFFF;
            if (diag_rd32(beg + (DWORD)(i * 4), &cp) && cp > 0x10000 && cp < 0x7FFF0000) {
                vc[i] = cp;
                if (diag_rd32(cp + 0x84, &b84)) { v85[i] = (b84 >> 8) & 0xFF; v86[i] = (b84 >> 16) & 0xFF; }
                diag_rd32(cp + 0x80, &v80[i]);
                diag_rd32(cp + 0xA8, &va8[i]);
                if (diag_rd32(cp + 0xB4, &fv)) vb4[i] = (int)fv;
            }
        }
    }
    if (cnt > 2) {
        logf("DIAG71F240 #%d sess=%08X ret=%08X retConn=%08X ret80=%08X s110=%08X s10C=%08X match=%d conns=%d "
             "c0=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) c1=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) "
             "c2=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) c3=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) tid=%lu",
             n, sess, retAddr, retConn, (unsigned)retId80, (unsigned)s110, (unsigned)s10c, match, cnt,
             vc[0], v85[0], v86[0], (unsigned)v80[0], (unsigned)va8[0], vb4[0],
             vc[1], v85[1], v86[1], (unsigned)v80[1], (unsigned)va8[1], vb4[1],
             vc[2], v85[2], v86[2], (unsigned)v80[2], (unsigned)va8[2], vb4[2],
             vc[3], v85[3], v86[3], (unsigned)v80[3], (unsigned)va8[3], vb4[3],
             GetCurrentThreadId());
    } else {
        logf("DIAG71F240 #%d sess=%08X ret=%08X retConn=%08X ret80=%08X s110=%08X s10C=%08X match=%d conns=%d "
             "c0=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) c1=%08X(85=%02X,86=%02X,80=%X,a8=%X,b4=%d) tid=%lu",
             n, sess, retAddr, retConn, (unsigned)retId80, (unsigned)s110, (unsigned)s10c, match, cnt,
             vc[0], v85[0], v86[0], (unsigned)v80[0], (unsigned)va8[0], vb4[0],
             vc[1], v85[1], v86[1], (unsigned)v80[1], (unsigned)va8[1], vb4[1],
             GetCurrentThreadId());
    }
}
__declspec(naked) static void diag129_71F240_hook() {
    __asm {
        push ecx
        push dword ptr [esp + 4]
        call dword ptr [g_i129_71F240Tramp]
        pushad
        push eax
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x2C]
        call diag129_71F240_post
        add esp, 12
        popad
        lea esp, [esp + 8]
        ret
    }
}
static void diag129_732F10_post(DWORD conn, DWORD retAddr, DWORD retEax) {
    static int n = 0, fireN = 0;
    n++;
    DWORD retAl = retEax & 0xFF;
    if (retAl != 0 && fireN < 40) {
        fireN++;
        diag129_log_conn("DIAG732F10-FIRE", n, conn, retAddr, retAl, "retAl");
        return;
    }
    if (n <= 20 || (n % 200) == 0) {
        logf("DIAG732F10 #%d conn=%08X ret=%08X retAl=%02X tid=%lu", n, conn, retAddr, retAl, GetCurrentThreadId());
    }
}
__declspec(naked) static void diag129_732F10_hook() {
    __asm {
        push ecx
        push dword ptr [esp + 4]
        call dword ptr [g_i129_732F10Tramp]
        pushad
        push eax
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x2C]
        call diag129_732F10_post
        add esp, 12
        popad
        lea esp, [esp + 8]
        ret
    }
}
static void diag129_732F30_post(DWORD conn, DWORD retAddr, DWORD retEax) {
    static int n = 0, fireN = 0;
    static DWORD prevRetAl = 0xFF;
    n++;
    DWORD retAl = retEax & 0xFF;
    int changed = (retAl != prevRetAl);
    prevRetAl = retAl;
    if ((retAl != 0 || changed) && fireN < 40) {
        fireN++;
        diag129_log_conn("DIAG732F30", n, conn, retAddr, retAl, "retAl");
        return;
    }
    if (n <= 20 || (n % 200) == 0) {
        logf("DIAG732F30 #%d conn=%08X ret=%08X retAl=%02X tid=%lu", n, conn, retAddr, retAl, GetCurrentThreadId());
    }
}
__declspec(naked) static void diag129_732F30_hook() {
    __asm {
        push ecx
        push dword ptr [esp + 4]
        call dword ptr [g_i129_732F30Tramp]
        pushad
        push eax
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x2C]
        call diag129_732F30_post
        add esp, 12
        popad
        lea esp, [esp + 8]
        ret
    }
}
// B2c-130: 8 read-only diagnostic hooks (IDs 47..50 + 4 dedicated).
static BYTE *g_i130_745C20Tramp = NULL;
static BYTE *g_i130_72B250Tramp = NULL;
static BYTE *g_i130_72B4B0Tramp = NULL;
static BYTE *g_i130_72EC60Tramp = NULL;
static BYTE *g_i130_72ED10Tramp = NULL;
static BYTE *g_i130_731B60Tramp = NULL;
static BYTE *g_i130_719D70Tramp = NULL;
static BYTE *g_i130_72C460Tramp = NULL;
static void diag130_745C20_log(DWORD conn, DWORD retaddr) {
    static int n = 0;
    n++;
    if (n > 80 && (n % 100) != 0) return;
    diag129_log_conn("DIAG745C20", n, conn, retaddr, 0, "arg");
}
__declspec(naked) static void diag130_745C20_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x1C]
        call diag130_745C20_log
        add esp, 8
        popad
        jmp dword ptr [g_i130_745C20Tramp]
    }
}
__declspec(naked) static void diag130_72B250_hook() {  // Pattern B (sess, a1)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 47
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i130_72B250Tramp]
    }
}
__declspec(naked) static void diag130_72B4B0_hook() {  // Pattern C (sess, a1, a2)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 48
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i130_72B4B0Tramp]
    }
}
__declspec(naked) static void diag130_72EC60_hook() {  // Pattern B (sess, a1)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 49
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i130_72EC60Tramp]
    }
}
__declspec(naked) static void diag130_72ED10_hook() {  // Pattern B (sess, a1)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push 0
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        push 50
        call diag127_entry
        add esp, 20
        popad
        jmp dword ptr [g_i130_72ED10Tramp]
    }
}
static void diag130_731B60_log(DWORD ch, DWORD ret, DWORD wrap, DWORD idx) {
    static int n = 0;
    n++;
    if (n > 80) return;
    DWORD portW = 0, tport = 0;
    if (ch > 0x10000 && ch < 0x7FFF0000) {
        if (diag_rd32(ch + 0x38, &portW)) portW &= 0xFFFF;
        diag_rd32(ch + 0x34, &tport);
    }
    logf("DIAG731B60 #%d ch=%08X ret=%08X port=%u tport=%08X wrap=%08X idx=%u tid=%lu",
         n, ch, ret, (unsigned)portW, tport, wrap, (unsigned)idx, GetCurrentThreadId());
}
__declspec(naked) static void diag130_731B60_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag130_731B60_log
        add esp, 16
        popad
        jmp dword ptr [g_i130_731B60Tramp]
    }
}
static void diag130_719D70_log(DWORD mgr, DWORD ret, DWORD ch, DWORD idx, DWORD addr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    DWORD chPort = 0, ip = 0;
    if (ch > 0x10000 && ch < 0x7FFF0000) {
        if (diag_rd32(ch + 0x38, &chPort)) chPort &= 0xFFFF;
    }
    if (addr > 0x10000 && addr < 0x7FFF0000) diag_rd32(addr, &ip);
    logf("DIAG719D70 #%d mgr=%08X ret=%08X ch=%08X chPort=%u idx=%u addr=%08X ip=%08X tid=%lu",
         n, mgr, ret, ch, (unsigned)chPort, (unsigned)idx, addr, ip, GetCurrentThreadId());
}
__declspec(naked) static void diag130_719D70_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x28]
        call diag130_719D70_log
        add esp, 20
        popad
        jmp dword ptr [g_i130_719D70Tramp]
    }
}
static void diag130_72C460_log(DWORD obj, DWORD ret, DWORD outRef, DWORD addr) {
    static int n = 0;
    n++;
    if (n > 80) return;
    DWORD ip = 0;
    if (addr > 0x10000 && addr < 0x7FFF0000) diag_rd32(addr, &ip);
    logf("DIAG72C460 #%d obj=%08X ret=%08X outRef=%08X addr=%08X ip=%08X tid=%lu",
         n, obj, ret, outRef, addr, ip, GetCurrentThreadId());
}
__declspec(naked) static void diag130_72C460_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag130_72C460_log
        add esp, 16
        popad
        jmp dword ptr [g_i130_72C460Tramp]
    }
}
// B2c-121: connect-queue purge diagnostics (732B30).
static BYTE *g_732b3Tramp = NULL;
static void diag732B30_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD b49 = 0xFF, b4b = 0xFF, cnt = 0xFFFFFFFF, head8 = 0, head14 = 0;
    if (ecxReg) {
        diag_rd32(ecxReg + 0x49, &b49);
        diag_rd32(ecxReg + 0x4B, &b4b);
        diag_rd32(ecxReg + 0x18, &cnt);
        diag_rd32(ecxReg + 8, &head8);
        diag_rd32(ecxReg + 0x14, &head14);
    }
    logf("DIAG732B30 #%d obj=%08X b49=%02X b4B=%02X cnt=%d head8=%08X head14=%08X tid=%lu", n, ecxReg, b49 & 0xFF, b4b & 0xFF, (int)cnt, head8, head14, GetCurrentThreadId());
}
__declspec(naked) static void diag732B30_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag732B30_log
        add esp, 4
        popad
        jmp dword ptr [g_732b3Tramp]
    }
}
// B2c-120: 704160 gate force-zero ONLY at D551F0 first check (ret 0xD5523B); holder-f4 presence otherwise short-circuits accept.
static BYTE *g_704160Tramp = NULL;
static volatile LONG g_force704160 = 0;
static void diag704160_check(DWORD retAddr, DWORD holder) {
    static int n = 0;
    int force = (retAddr == 0x00D5523B) ? 1 : 0;
    InterlockedExchange(&g_force704160, force);
    if (!g_verboseLog) return;
    n++;
    if (force || n <= 12) {
        DWORD hf0 = 0, hf4 = 0;
        if (holder) { diag_rd32(holder, &hf0); diag_rd32(holder + 4, &hf4); }
        logf("DIAG704160 #%d ret=%08X holder=%08X f0=%08X f4=%08X force0=%d tid=%lu", n, retAddr, holder, hf0, hf4, force, GetCurrentThreadId());
    }
}
__declspec(naked) static void diag704160_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        push dword ptr [esp + 0x24]
        call diag704160_check
        add esp, 8
        popad
        cmp dword ptr [g_force704160], 0
        je normal704160
        xor eax, eax
        ret
    normal704160:
        jmp dword ptr [g_704160Tramp]
    }
}
static BYTE *g_d551fTramp = NULL;
static void diagD551F0_log(DWORD gmgr) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD m94 = 0xFFFFFFFF, m8c = 0xFF, hf0 = 0, hf4 = 0;
    if (gmgr) {
        diag_rd32(gmgr + 0x94, &m94);
        diag_rd32(gmgr + 0x8C, &m8c);
        diag_rd32(gmgr + 4, &hf0);
        diag_rd32(gmgr + 8, &hf4);
    }
    logf("DIAGD551F0 #%d gmgr=%08X gmgr94=%d f8C=%02X holderF0=%08X holderF4=%08X tid=%lu", n, gmgr, (int)(m94 & 0xFF), m8c & 0xFF, hf0, hf4, GetCurrentThreadId());
}
__declspec(naked) static void diagD551F0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        call diagD551F0_log
        add esp, 4
        popad
        jmp dword ptr [g_d551fTramp]
    }
}
static BYTE *g_722ebTramp = NULL;
static void diag722EB0_log(DWORD obj, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD f134 = 0;
    if (obj) diag_rd32(obj + 0x134, &f134);
    logf("DIAG722EB0 #%d obj=%08X a1=%08X a2=%08X f134=%08X tid=%lu", n, obj, a1, a2, f134, GetCurrentThreadId());
}
__declspec(naked) static void diag722EB0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x20]
        call diag722EB0_log
        add esp, 12
        popad
        jmp dword ptr [g_722ebTramp]
    }
}
static BYTE *g_71bbdTramp = NULL;
static void diag71BBD0_log(DWORD obj, DWORD a1, DWORD a2) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD b28 = 0xFF, b90 = 0xFF, f8c = 0xFFFFFFFF;
    if (obj) {
        diag_rd32(obj + 0x28, &b28);
        diag_rd32(obj + 0x90, &b90);
        diag_rd32(obj + 0x8C, &f8c);
    }
    logf("DIAG71BBD0 #%d obj=%08X a1=%08X a2=%08X b28=%02X b90=%02X f8C=%08X tid=%lu", n, obj, a1, a2, b28 & 0xFF, b90 & 0xFF, f8c, GetCurrentThreadId());
}
__declspec(naked) static void diag71BBD0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x20]
        call diag71BBD0_log
        add esp, 12
        popad
        jmp dword ptr [g_71bbdTramp]
    }
}
static BYTE *g_709ceTramp = NULL;
static void diag709CE0_log(DWORD ecxReg, DWORD a1, DWORD a2, DWORD a3) {
    static int n = 0;
    n++;
    if (n > 20) return;
    logf("DIAG709CE0 #%d ecx=%08X a1=%08X a2=%08X a3=%08X tid=%lu", n, ecxReg, a1, a2, a3, GetCurrentThreadId());
}
__declspec(naked) static void diag709CE0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x24]
        call diag709CE0_log
        add esp, 16
        popad
        jmp dword ptr [g_709ceTramp]
    }
}
// B2c-64: phantom-spawn gate diagnostics (DD2B90 / DCC490 / DCC4F0 / DCC250), read-only.
static BYTE *g_dd2bTramp = NULL;
static BYTE *g_dcc49Tramp = NULL;
static BYTE *g_dcc4fTramp = NULL;
static BYTE *g_dcc25Tramp = NULL;
static void diagDD2B90_log(DWORD param1, DWORD chrObj) {
    static int n = 0;
    static int skipped = 0;
    DWORD timerBits = 0, kind = 0;
    if (chrObj) {
        diag_rd32(chrObj + 0x1DC, &timerBits);
        diag_rd32(chrObj + 0x70, &kind);
    }
    float tf = 0.0f;
    memcpy(&tf, &timerBits, 4);
    if (tf > 0.0f) {
        if (++skipped <= 3) logf("DIAGDD2B90 skip(timer>0) param=%08X chr=%08X kind=%d timerBits=%08X", param1, chrObj, (int)kind, timerBits);
        return;
    }
    n++;
    if (n > 30) return;
    DWORD f188 = 0xFF, f104 = 0;
    if (param1) {
        diag_rd32(param1 + 0x188, &f188);
        diag_rd32(param1 + 0x104, &f104);
    }
    DWORD blkOff = (kind == 1) ? 0x274 : (kind == 2) ? 0x28C : (kind == 3) ? 0x2A4 : 0;
    DWORD blkPtr = 0, actorId = 0xFFFFFFFF;
    if (chrObj && blkOff) {
        diag_rd32(chrObj + blkOff + 8, &blkPtr);
        if (blkPtr) diag_rd32(blkPtr + 0xC, &actorId);
    }
    logf("DIAGDD2B90 #%d param=%08X chr=%08X kind=%d timerBits=%08X f188=%02X f104=%02X blkPtr=%08X actorId=%d tid=%lu", n, param1, chrObj, (int)kind, timerBits, f188 & 0xFF, f104 & 0xFF, blkPtr, (int)actorId, GetCurrentThreadId());
}
__declspec(naked) static void diagDD2B90_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x00]
        push dword ptr [esp + 0x28]
        call diagDD2B90_log
        add esp, 8
        popad
        jmp dword ptr [g_dd2bTramp]
    }
}
static void diagDCC49_log(DWORD chrObj, DWORD posObj, DWORD tagId) {
    static int n1 = 0, n2 = 0;
    int *pn = (tagId == 490) ? &n1 : &n2;
    (*pn)++;
    if (*pn > 20) return;
    DWORD kind = 0;
    if (chrObj) diag_rd32(chrObj + 0x70, &kind);
    DWORD blkOff = (kind == 1) ? 0x274 : (kind == 2) ? 0x28C : (kind == 3) ? 0x2A4 : 0;
    DWORD blkPtr = 0, actorId = 0xFFFFFFFF;
    if (chrObj && blkOff) {
        diag_rd32(chrObj + blkOff + 8, &blkPtr);
        if (blkPtr) diag_rd32(blkPtr + 0xC, &actorId);
    }
    logf("%s #%d chr=%08X pos=%08X kind=%d blkPtr=%08X actorId=%d tid=%lu", (tagId == 490) ? "DIAGDCC490" : "DIAGDCC4F0", *pn, chrObj, posObj, (int)kind, blkPtr, (int)actorId, GetCurrentThreadId());
}
__declspec(naked) static void diagDCC490_hook() {
    __asm {
        pushad
        push 490
        push dword ptr [esp + 0x18]
        push dword ptr [esp + 0x20]
        call diagDCC49_log
        add esp, 12
        popad
        jmp dword ptr [g_dcc49Tramp]
    }
}
__declspec(naked) static void diagDCC4F0_hook() {
    __asm {
        pushad
        push 0x4F0
        push dword ptr [esp + 0x18]
        push dword ptr [esp + 0x20]
        call diagDCC49_log
        add esp, 12
        popad
        jmp dword ptr [g_dcc4fTramp]
    }
}
static void diagDCC250_log(DWORD obj, DWORD actorId, DWORD posVec) {
    static int n = 0;
    n++;
    InterlockedIncrement(&g_dcc250Count);
    if (n > 20) return;
    DWORD kind = 0, p0 = 0, p1 = 0, p2 = 0, p3 = 0;
    if (obj) diag_rd32(obj + 0x70, &kind);
    if (posVec) {
        diag_rd32(posVec, &p0);
        diag_rd32(posVec + 4, &p1);
        diag_rd32(posVec + 8, &p2);
        diag_rd32(posVec + 0xC, &p3);
    }
    logf("DIAGDCC250 #%d obj=%08X actorId=%d kind=%d posBits=%08X/%08X/%08X/%08X tid=%lu", n, obj, (int)actorId, (int)kind, p0, p1, p2, p3, GetCurrentThreadId());
}
__declspec(naked) static void diagDCC250_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        call diagDCC250_log
        add esp, 12
        popad
        jmp dword ptr [g_dcc25Tramp]
    }
}
// B2c-65: session-tick phantom gate context (104ECE0 entry: in_EAX mgr, param1 registry, param2 chr temp).
static BYTE *g_104ecTramp = NULL;
static void diag104ECE0_log(DWORD inEax, DWORD param1, DWORD chrObj) {
    static int n = 0;
    n++;
    if (n > 30) return;
    DWORD kind = 0, f34 = 0xFFFFFFFF, p1vt = 0;
    if (chrObj) diag_rd32(chrObj + 0x70, &kind);
    if (inEax) diag_rd32(inEax + 0x34, &f34);
    if (param1) diag_rd32(param1, &p1vt);
    DWORD blkOff = (kind == 1) ? 0x274 : (kind == 2) ? 0x28C : (kind == 3) ? 0x2A4 : 0;
    DWORD blkPtr = 0, blkVt = 0, actorId = 0xFFFFFFFF, actorId8 = 0xFFFFFFFF;
    if (chrObj && blkOff) {
        diag_rd32(chrObj + blkOff + 8, &blkPtr);
        if (blkPtr) {
            diag_rd32(blkPtr, &blkVt);
            diag_rd32(blkPtr + 0xC, &actorId);
            diag_rd32(blkPtr + 8, &actorId8);
        }
    }
    logf("DIAG104ECE0 #%d inEAX=%08X f34=%d param1=%08X p1vt=%08X chr=%08X kind=%d blkPtr=%08X blkVt=%08X actorIdC=%d actorId8=%d tid=%lu", n, inEax, (int)f34, param1, p1vt, chrObj, (int)kind, blkPtr, blkVt, (int)actorId, (int)actorId8, GetCurrentThreadId());
}
__declspec(naked) static void diag104ECE0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diag104ECE0_log
        add esp, 12
        popad
        jmp dword ptr [g_104ecTramp]
    }
}
// B2c-66: per-chr session-tick dispatch state ([chr+0x130] vtbl+8): 1=spawn path (104ECE0).
static BYTE *g_1002aTramp = NULL;
static void diag1002A00_log(DWORD chrObj, DWORD param1) {
    static int n = 0;
    n++;
    if (n > 40) return;
    DWORD obj130 = 0, vt = 0, kind = 0;
    int state = -999;
    if (chrObj) {
        diag_rd32(chrObj + 0x130, &obj130);
        diag_rd32(chrObj + 0x70, &kind);
    }
    if (obj130) {
        diag_rd32(obj130, &vt);
        if (vt) {
            DWORD fnAddr = 0;
            diag_rd32(vt + 8, &fnAddr);
            if (fnAddr) {
                __try { state = ((int(__thiscall *)(void *))(ULONG_PTR)fnAddr)((void *)(ULONG_PTR)obj130); } __except (EXCEPTION_EXECUTE_HANDLER) { state = -998; }
            }
        }
    }
    logf("DIAG1002A00 #%d chr=%08X param1=%08X obj130=%08X vt=%08X state=%d kind=%d tid=%lu", n, chrObj, param1, obj130, vt, state, (int)kind, GetCurrentThreadId());
}
__declspec(naked) static void diag1002A00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x04]
        call diag1002A00_log
        add esp, 8
        popad
        jmp dword ptr [g_1002aTramp]
    }
}
// B2c-66: session temp registration checkpoints (7042B0 string/register, 46FED0 list insert).
static BYTE *g_7042Tramp = NULL;
static BYTE *g_46feTramp = NULL;
static void diag7042B0_log(DWORD holder, DWORD argObj) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD avt = 0, h34 = 0;
    if (argObj) diag_rd32(argObj, &avt);
    if (holder) diag_rd32(holder + 0x34, &h34);
    logf("DIAG7042B0 #%d holder=%08X h34=%08X arg=%08X argVt=%08X tid=%lu", n, holder, h34, argObj, avt, GetCurrentThreadId());
}
__declspec(naked) static void diag7042B0_hook() {  // B2c-107: swap skip removed (crash root was type7 registration, now blocked at DDC340)
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diag7042B0_log
        add esp, 8
        popad
        jmp dword ptr [g_7042Tramp]
    }
}
static void diag46FED0_log(DWORD listMgr, DWORD obj) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD kind = 0, head = 0;
    if (listMgr) diag_rd32(listMgr + 0xC, &head);
    if (obj) diag_rd32(obj + 0x70, &kind);
    logf("DIAG46FED0 #%d listMgr=%08X headC=%08X obj=%08X kind70=%d tid=%lu", n, listMgr, head, obj, (int)kind, GetCurrentThreadId());
}
__declspec(naked) static void diag46FED0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diag46FED0_log
        add esp, 8
        popad
        jmp dword ptr [g_46feTramp]
    }
}
// B2c-70: chr session-tick entry diagnostics (E19F50 motion tick + 1002BA0 state dispatch).
static BYTE *g_e19fTramp = NULL;
static BYTE *g_1002bTramp = NULL;
static int sess_state_call(DWORD obj) {
    DWORD vt = 0, fnAddr = 0;
    if (!obj) return -999;
    diag_rd32(obj, &vt);
    if (!vt || !diag_rd32(vt + 8, &fnAddr) || !fnAddr) return -998;
    __try { return ((int(__thiscall *)(void *))(ULONG_PTR)fnAddr)((void *)(ULONG_PTR)obj); } __except (EXCEPTION_EXECUTE_HANDLER) { return -997; }
}
static DWORD g_localSessEdx = 0;  // B2c-71: first inEdx seen = local player session obj; filtered out below
static void diagE19F50_log(DWORD param1, DWORD inEcx, DWORD inEdx) {
    static int n = 0;
    static int tot = 0;
    tot++;
    if (!inEdx) return;  // only session-chr ticks (in_EDX = session subobj)
    if (!g_localSessEdx) g_localSessEdx = inEdx;
    DWORD gmgrT = *(DWORD *)0x13DFE4C;
    if (inEdx == g_localSessEdx && param1 != gmgrT + 0x2C) return;  // B2c-71: skip local-chr flood; log phantom/temp ticks only
    n++;
    if (n > 30) return;
    DWORD kind = 0;
    if (param1) diag_rd32(param1 + 0x70, &kind);
    int st = sess_state_call(inEdx);
    logf("DIAGE19F50 #%d tot=%d param1=%08X inECX=%08X inEDX=%08X state=%d kind=%d tid=%lu", n, tot, param1, inEcx, inEdx, st, (int)kind, GetCurrentThreadId());
}
__declspec(naked) static void diagE19F50_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x14]
        push dword ptr [esp + 0x1C]
        push dword ptr [esp + 0x2C]
        call diagE19F50_log
        add esp, 12
        popad
        jmp dword ptr [g_e19fTramp]
    }
}
static void diag1002BA0_log(DWORD inEax, DWORD inEsi, DWORD inEbx) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD obj12c = 0, kind = 0;
    if (inEax) {
        diag_rd32(inEax + 0x12C, &obj12c);
        diag_rd32(inEax + 0x70, &kind);
    }
    int st = obj12c ? sess_state_call(obj12c) : -999;
    logf("DIAG1002BA0 #%d inEAX=%08X inEBX=%08X obj12C=%08X state=%d kind=%d tid=%lu", n, inEax, inEbx, obj12c, st, (int)kind, GetCurrentThreadId());
}
__declspec(naked) static void diag1002BA0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x10]
        push dword ptr [esp + 0x08]
        push dword ptr [esp + 0x24]
        call diag1002BA0_log
        add esp, 12
        popad
        jmp dword ptr [g_1002bTramp]
    }
}
// B2c-71: state-1 dispatch entry (1002B10): fires per session chr in tick list.
static BYTE *g_1002b1Tramp = NULL;
static void diag1002B10_log(DWORD inEax, DWORD param1) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD obj130 = 0, kind = 0;
    if (inEax) {
        diag_rd32(inEax + 0x130, &obj130);
        diag_rd32(inEax + 0x70, &kind);
    }
    int st = obj130 ? sess_state_call(obj130) : -999;
    logf("DIAG1002B10 #%d chr=%08X param1=%08X obj130=%08X state=%d kind=%d tid=%lu", n, inEax, param1, obj130, st, (int)kind, GetCurrentThreadId());
}
__declspec(naked) static void diag1002B10_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x20]
        call diag1002B10_log
        add esp, 8
        popad
        jmp dword ptr [g_1002b1Tramp]
    }
}
// B2c-92: session-object factory (708B00) path diagnostics.
static BYTE *g_708bTramp = NULL;
static void diag708B00_log(DWORD ecxObj) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD f1c = 0, f18 = 0, f30 = 0, f28 = 0xFF, f2c = 0, pvVt = 0, vt28 = 0, vt2c = 0, e2Vt = 0;
    if (ecxObj) {
        diag_rd32(ecxObj + 0x1C, &f1c);
        diag_rd32(ecxObj + 0x18, &f18);
        diag_rd32(ecxObj + 0x30, &f30);
        diag_rd32(ecxObj + 0x28, &f28);
        diag_rd32(ecxObj + 0x2C, &f2c);
    }
    if (f1c) {
        diag_rd32(f1c, &pvVt);
        if (pvVt) { diag_rd32(pvVt + 0x28, &vt28); diag_rd32(pvVt + 0x2C, &vt2c); }
    }
    if (f2c) diag_rd32(f2c, &e2Vt);
    logf("DIAG708B00 #%d ecx=%08X f1C=%08X pvVt=%08X vt28=%08X vt2C=%08X f18=%d f30=%08X f28=%02X f2C=%08X e2Vt=%08X tid=%lu", n, ecxObj, f1c, pvVt, vt28, vt2c, (int)f18, f30, f28 & 0xFF, f2c, e2Vt, GetCurrentThreadId());
}
__declspec(naked) static void diag708B00_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x18]
        call diag708B00_log
        add esp, 4
        popad
        jmp dword ptr [g_708bTramp]
    }
}
// B2c-93: reuse-candidate identity + drain-list anomaly diagnostics.
static BYTE *g_726fTramp = NULL;
static void diag726F90_log(DWORD edi2, DWORD argPtr) {
    static int n = 0;
    n++;
    if (n > 20) return;
    DWORD cand = 0, cvt = 0, c28 = 0xFF, vb = 0, ve = 0;
    if (argPtr) diag_rd32(argPtr, &cand);
    if (cand) { diag_rd32(cand, &cvt); diag_rd32(cand + 0x28, &c28); }
    if (edi2) { diag_rd32(edi2 + 0x28, &vb); diag_rd32(edi2 + 0x2C, &ve); }
    int cnt = (vb && ve >= vb && ((ve - vb) & 3) == 0 && (ve - vb) < 0x1000) ? (int)((ve - vb) >> 2) : -1;
    logf("DIAG726F90 #%d edi2=%08X cand=%08X candVt=%08X cand28=%02X vecB=%08X vecE=%08X cnt=%d tid=%lu", n, edi2, cand, cvt, c28 & 0xFF, vb, ve, cnt, GetCurrentThreadId());
}
__declspec(naked) static void diag726F90_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diag726F90_log
        add esp, 8
        popad
        jmp dword ptr [g_726fTramp]
    }
}
static BYTE *g_7039Tramp = NULL;
static int g_summonSeen = 0;
static void diag703930_log(DWORD buffer, DWORD cand) {
    static int n = 0;
    n++;
    g_summonSeen = 1;
    if (n > 20) return;
    DWORD bf0 = 0, bf4 = 0, cvt = 0, c28 = 0xFF, c10 = 0xFF, c12 = 0xFF;
    if (buffer) { diag_rd32(buffer, &bf0); diag_rd32(buffer + 4, &bf4); }
    if (cand) { diag_rd32(cand, &cvt); diag_rd32(cand + 0x28, &c28); diag_rd32(cand + 0x10, &c10); diag_rd32(cand + 0x12, &c12); }
    logf("DIAG703930 #%d buf=%08X preF0=%08X preF4=%08X cand=%08X candVt=%08X cand28=%02X cand10=%02X cand12=%02X tid=%lu", n, buffer, bf0, bf4, cand, cvt, c28 & 0xFF, c10 & 0xFF, c12 & 0xFF, GetCurrentThreadId());
}
__declspec(naked) static void diag703930_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diag703930_log
        add esp, 8
        popad
        jmp dword ptr [g_7039Tramp]
    }
}
static DWORD g_mgrStack[16] = {0};
static int g_mgrDepth = 0;
static DWORD g_d91497RestoreMgr = 0;
static BYTE *g_d913Tramp = NULL;
static void diagD91330_log(DWORD mgr, DWORD arg1, DWORD arg2bits) {
    static int n = 0;
    static int prevCnt = -1;
    static int dumps = 0;
    n++;
    if (g_mgrDepth < 16) g_mgrStack[g_mgrDepth++] = mgr;
    if (!g_verboseLog) return;
    DWORD sent = 0, cnt = 0xFFFFFFFF;
    if (mgr) { diag_rd32(mgr + 0x28, &sent); diag_rd32(mgr + 0x2C, &cnt); }
    bool cntChanged = ((int)cnt != prevCnt);
    prevCnt = (int)cnt;
    if (n > 20 && (n % 600) != 0 && !cntChanged) return;
    logf("DIAGD91330 #%d mgr=%08X arg1=%08X arg2=%08X sent=%08X cnt=%d tid=%lu", n, mgr, arg1, arg2bits, sent, (int)cnt, GetCurrentThreadId());
    if ((cntChanged && n > 20) || (n % 1800) == 0 || (g_summonSeen && (n % 150) == 0)) {
        if (dumps >= 14) return;
        dumps++;
        DWORD node = 0;
        if (sent) diag_rd32(sent, &node);
        for (int i = 0; i < 80 && node && node != sent; i++) {
            DWORD obj = 0, vt = 0, nxt = 0;
            diag_rd32(node, &nxt);
            diag_rd32(node + 8, &obj);
            bool ok = obj && diag_rd32(obj, &vt);
            logf("DIAGD91330-DUMP d=%d i=%d node=%08X obj=%08X vt=%08X%s", dumps, i, node, obj, vt, ok ? "" : " UNREADABLE");
            node = nxt;
        }
    }
}
__declspec(naked) static void diagD91330_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x08]
        call diagD91330_log
        add esp, 12
        popad
        jmp dword ptr [g_d913Tramp]
    }
}
static BYTE *g_d914Tramp = NULL;
static DWORD g_d914LastNode = 0, g_d914LastObj = 0, g_d914LastVt = 0;
static DWORD g_d914Mgr = 0;
static void diag_wr32(DWORD ptr, DWORD val) {
    if (ptr <= 0x10000 || ptr >= 0x7FFF0000) return;
    __try { *(DWORD *)(ULONG_PTR)ptr = val; } __except (EXCEPTION_EXECUTE_HANDLER) {}
}
static DWORD g_nodeObjMapNode[512] = {0};
static DWORD g_nodeObjMapObj[512] = {0};
static DWORD g_d91480SkipNext = 0;
static DWORD g_fakeNodeNext = 0, g_fakeNodePrev = 0, g_fakeNodeObj = 0;
static DWORD g_fakeVtbl[2] = {0, 0};
static DWORD g_fakeObjStruct[8] = {0};
__declspec(naked) static void fake_update() {
    __asm { ret 8 }
}
static int nodeobj_obj_ok(DWORD o) {
    if (!o) return 0;
    DWORD vt = 0, slot4 = 0;
    if (!diag_rd32(o, &vt)) return 0;
    if (vt < 0x11F6000 || vt >= 0x11F8000) return 0;
    if (!diag_rd32(vt + 4, &slot4)) return 0;
    if (slot4 < 0x401000 || slot4 >= 0x10F0000) return 0;
    return 1;
}
static DWORD nodeobj_any_valid_obj() {
    for (int i = 0; i < 512; i++) {
        DWORD o = g_nodeObjMapObj[i];
        if (!o) continue;
        DWORD vt = 0;
        if (diag_rd32(o, &vt) && vt == 0x011F6E04 && nodeobj_obj_ok(o)) return o;
    }
    for (int i = 0; i < 512; i++) {
        DWORD o = g_nodeObjMapObj[i];
        if (o && nodeobj_obj_ok(o)) return o;
    }
    return 0;
}
static int nodeobj_fake_exit(DWORD mgr, DWORD preferredObj) {
    (void)preferredObj;
    DWORD sent = 0;
    if (mgr) diag_rd32(mgr + 0x28, &sent);
    if (!sent) return 0;
    g_fakeVtbl[0] = 0;
    g_fakeVtbl[1] = (DWORD)(ULONG_PTR)&fake_update;
    g_fakeObjStruct[0] = (DWORD)(ULONG_PTR)g_fakeVtbl;
    g_fakeNodeNext = sent;
    g_fakeNodePrev = sent;
    g_fakeNodeObj = (DWORD)(ULONG_PTR)g_fakeObjStruct;
    g_d91480SkipNext = (DWORD)(ULONG_PTR)&g_fakeNodeNext;
    return 1;
}
static void nodeobj_remember(DWORD node, DWORD obj) {
    if (!node || !obj) return;
    unsigned idx = ((node >> 4) ^ (node >> 13)) & 511;
    g_nodeObjMapNode[idx] = node;
    g_nodeObjMapObj[idx] = obj;
}
static DWORD nodeobj_lookup(DWORD node) {
    unsigned idx = ((node >> 4) ^ (node >> 13)) & 511;
    if (g_nodeObjMapNode[idx] == node) return g_nodeObjMapObj[idx];
    return 0;
}
static int nodeobj_unlink(DWORD mgr, DWORD node) {
    DWORD nxt = 0, prv = 0;
    if (!diag_rd32(node, &nxt) || !diag_rd32(node + 4, &prv) || !nxt || !prv) return 0;
    diag_wr32(prv, nxt);
    diag_wr32(nxt + 4, prv);
    if (mgr) {
        DWORD cnt = 0;
        if (diag_rd32(mgr + 0x2C, &cnt) && cnt > 0) diag_wr32(mgr + 0x2C, cnt - 1);
    }
    g_d91480SkipNext = nxt;
    return 1;
}
static DWORD nodeobj_repair_value(DWORD node, DWORD badVal) {
    DWORD r = nodeobj_lookup(node);
    if (r && r != badVal) {
        DWORD rvt = 0;
        if (diag_rd32(r, &rvt) && rvt >= 0x401000 && rvt <= 0x1400000) return r;
    }
    r = g_d914LastObj;
    if (r && r != badVal) {
        DWORD rvt = 0;
        if (diag_rd32(r, &rvt) && rvt >= 0x401000 && rvt <= 0x1400000) return r;
    }
    return 0;
}
static void diagD91480_log(DWORD mgr, DWORD node) {
    static int n = 0, logged = 0;
    n++;
    DWORD prevLastObj = g_d914LastObj;
    DWORD obj = 0, vt = 0, b10 = 0xFF, b12 = 0xFF;
    if (node) diag_rd32(node + 8, &obj);
    if (obj) { diag_rd32(obj, &vt); diag_rd32(obj + 0x10, &b10); diag_rd32(obj + 0x12, &b12); }
    g_d914LastNode = node; g_d914LastObj = obj; g_d914LastVt = vt;
    g_d914Mgr = mgr;
    bool isFakeNode = (node == (DWORD)(ULONG_PTR)&g_fakeNodeNext);
    bool anomalous = !isFakeNode && (vt < 0x401000 || vt > 0x1400000);
    if (!anomalous) nodeobj_remember(node, obj);
    else {
        static int fixlog = 0;
        DWORD repair = nodeobj_repair_value(node, obj);
        int unlinked = 0;
        if (repair) diag_wr32(node + 8, repair);
        else {
            unlinked = nodeobj_unlink(mgr, node);
            if (!unlinked) nodeobj_fake_exit(mgr, prevLastObj);
        }
        if (fixlog < 20) {
            fixlog++;
            DWORD chk = 0;
            diag_rd32(node + 8, &chk);
            logf("DIAGD91480 FIX #%d mgr=%08X node=%08X obj=%08X repair=%08X unlinked=%d skipNext=%08X now8=%08X tid=%lu", fixlog, mgr, node, obj, repair, unlinked, g_d91480SkipNext, chk, GetCurrentThreadId());
        }
    }
    if (!anomalous && n > 10) return;
    if (logged >= 40) return;
    logged++;
    logf("DIAGD91480 #%d mgr=%08X node=%08X obj=%08X objVt=%08X b10=%02X b12=%02X%s tid=%lu", n, mgr, node, obj, vt, b10 & 0xFF, b12 & 0xFF, anomalous ? " ANOM" : "", GetCurrentThreadId());
}
__declspec(naked) static void diagD91480_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x04]
        push dword ptr [esp + 0x04]
        call diagD91480_log
        add esp, 8
        mov eax, dword ptr [g_d91480SkipNext]
        test eax, eax
        je noskip80
        mov dword ptr [esp + 0x04], eax
        mov dword ptr [g_d91480SkipNext], 0
    noskip80:
        popad
        jmp dword ptr [g_d914Tramp]
    }
}
static BYTE *g_d913fTramp = NULL;
static void diagD913F0_log(DWORD mgr, DWORD node) {
    static int logged = 0;
    DWORD obj = 0, vt = 0;
    if (node) diag_rd32(node + 8, &obj);
    bool ok = obj && diag_rd32(obj, &vt);
    bool anomalous = !ok || vt < 0x401000 || vt > 0x1400000;
    if (!anomalous) return;
    logged++;
    DWORD repair = nodeobj_repair_value(node, obj);
    if (repair) diag_wr32(node + 8, repair);
    if (logged > 20) return;
    DWORD n0 = 0, n4 = 0;
    if (node) { diag_rd32(node, &n0); diag_rd32(node + 4, &n4); }
    logf("DIAGD913F0 ANOM #%d mgr=%08X node=%08X nxt=%08X prv=%08X obj=%08X vt=%08X ok=%d repair=%08X tid=%lu", logged, mgr, node, n0, n4, obj, vt, (int)ok, repair, GetCurrentThreadId());
}
__declspec(naked) static void diagD913F0_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x04]
        push dword ptr [esp + 0x04]
        call diagD913F0_log
        add esp, 8
        popad
        jmp dword ptr [g_d913fTramp]
    }
}
static BYTE *g_d91497Tramp = NULL;
static void diagD91497_log(DWORD mgr, DWORD node) {
    static int logged = 0;
    g_d91497RestoreMgr = (g_mgrDepth > 0) ? g_mgrStack[g_mgrDepth - 1] : 0;
    DWORD val = 0;
    if (node) diag_rd32(node + 8, &val);
    bool anomalous = (val >= 0x7FFF0000) || (val != 0 && val < 0x10000);
    if (!anomalous) return;
    logged++;
    DWORD repair = nodeobj_repair_value(node, val);
    int unlinked2 = 0;
    if (repair) diag_wr32(node + 8, repair);
    else {
        unlinked2 = nodeobj_unlink(g_d914Mgr, node);
        if (!unlinked2) nodeobj_fake_exit(g_d914Mgr, g_d914LastObj);
    }
    {
        DWORD chk2 = 0;
        diag_rd32(node + 8, &chk2);
        logf("DIAGD91497 FIX #%d node=%08X val=%08X repair=%08X unlinked=%d skipNext=%08X now8=%08X", logged, node, val, repair, unlinked2, g_d91480SkipNext, chk2);
    }
    if (logged > 10) return;
    DWORD w0 = 0, w1 = 0, w2 = 0, w3 = 0, w4 = 0, w5 = 0, w6 = 0, w7 = 0;
    if (g_d914LastObj) {
        diag_rd32(g_d914LastObj, &w0); diag_rd32(g_d914LastObj + 4, &w1);
        diag_rd32(g_d914LastObj + 8, &w2); diag_rd32(g_d914LastObj + 0xC, &w3);
        diag_rd32(g_d914LastObj + 0x10, &w4); diag_rd32(g_d914LastObj + 0x14, &w5);
        diag_rd32(g_d914LastObj + 0x18, &w6); diag_rd32(g_d914LastObj + 0x1C, &w7);
    }
    logf("DIAGD91497 ANOM #%d mgr=%08X node=%08X val=%08X repair=%08X lastNode=%08X lastObj=%08X lastVt=%08X objW=%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X tid=%lu", logged, mgr, node, val, repair, g_d914LastNode, g_d914LastObj, g_d914LastVt, w0, w1, w2, w3, w4, w5, w6, w7, GetCurrentThreadId());
}
__declspec(naked) static void diagD91497_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x04]
        push dword ptr [esp + 0x04]
        call diagD91497_log
        add esp, 8
        mov eax, dword ptr [g_d91497RestoreMgr]
        test eax, eax
        je skiprestore
        mov dword ptr [esp + 0x00], eax
    skiprestore:
        mov eax, dword ptr [g_d91480SkipNext]
        test eax, eax
        je noskip97
        mov dword ptr [esp + 0x04], eax
        mov dword ptr [g_d91480SkipNext], 0
    noskip97:
        popad
        jmp dword ptr [g_d91497Tramp]
    }
}
static BYTE *g_d91536Tramp = NULL;
static void diagD91536_log() {
    if (g_mgrDepth > 0) g_mgrDepth--;
}
__declspec(naked) static void diagD91536_hook() {
    __asm {
        pushad
        call diagD91536_log
        popad
        jmp dword ptr [g_d91536Tramp]
    }
}
static BYTE *g_ddbcxTramp = NULL;
static DWORD g_ddbcZeroRet = 0;
static void diagDDBCC0Exit_log(DWORD copy) {
    if (!copy) return;
    DWORD t22 = 0xFF, px = 0, py = 0, pz = 0;
    diag_rd32(copy + 0x22, &t22);
    diag_rd32(copy + 8, &px); diag_rd32(copy + 0xC, &py); diag_rd32(copy + 0x10, &pz);
    unsigned type = t22 & 0xFF;
    if (type == 7) g_ddbcZeroRet = 1;
    static int logged = 0;
    if (logged >= 30) return;
    logged++;
    logf("DIAGDDBCC0X #%d copy=%08X type22=%u pos=%08X/%08X/%08X%s tid=%lu", logged, copy, type, px, py, pz, type == 7 ? " ZEROED" : "", GetCurrentThreadId());
}
__declspec(naked) static void diagDDBCC0Exit_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x1C]
        call diagDDBCC0Exit_log
        add esp, 4
        cmp dword ptr [g_ddbcZeroRet], 0
        je skipzero
        mov dword ptr [g_ddbcZeroRet], 0
        mov dword ptr [esp + 0x1C], 0
    skipzero:
        popad
        jmp dword ptr [g_ddbcxTramp]
    }
}
// B2c-136: suppress EMEVD Event 0 1003[5] (SkipIfMultiplayerState state==1 Client) ONLY when the
// skipped block starts with 2005[3] (SetObjDisableState, at ins+1 or ins+2) — disables MSB-enabled
// multiplayer-only boundary fog walls & SFX on Guest identically to Host across all 13 DS1 maps.
static BYTE *g_bdc7aTramp = NULL;
static DWORD __cdecl coopBDC7A0_should_suppress(DWORD retAddr, DWORD stateByte, DWORD evIns) {
    if (!g_coopNoMpFogWalls) return 0;
    if (retAddr != 0x00BEB0E7) return 0;      // only 1003[5] SkipLinesIfMultiplayerState
    if ((stateByte & 0xFF) != 1) return 0;    // only state == 1 (Client / Phantom)
    if (evIns <= 0x10000 || evIns >= 0x7FFF0000) return 0;
    DWORD evId = 0xFFFFFFFF, curIns = 0, evDesc = 0, curIdx = 0, icnt = 0;
    if (!diag_rd32(evIns + 0x28, &evId) || evId != 0) return 0;  // Event 0 only
    if (!diag_rd32(evIns + 0x78, &curIns) || curIns <= 0x10000 || curIns >= 0x7FFF0000) return 0;
    if (!diag_rd32(evIns + 0x64, &evDesc) || evDesc <= 0x10000 || evDesc >= 0x7FFF0000) return 0;
    if (!diag_rd32(evIns + 0x70, &curIdx) || !diag_rd32(evDesc + 4, &icnt)) return 0;
    for (DWORD k = 1; k <= 2; k++) {
        if (curIdx + k >= icnt) break;
        DWORD b = 0, ix = 0;
        DWORD insPtr = curIns + k * 0x18;
        if (diag_rd32(insPtr, &b) && diag_rd32(insPtr + 4, &ix) && b == 2005 && ix == 3) {
            static volatile LONG supLog = 0;
            if (InterlockedIncrement(&supLog) <= 20)
                logf("MP-FOGWALL suppressed Event0 1003[5] Client-skip evIns=%08X curIdx=%u k=%u (B2c-136)", evIns, (unsigned)curIdx, (unsigned)k);
            return 1;
        }
    }
    return 0;
}
__declspec(naked) static void coopBDC7A0_hook() {
    __asm {
        pushad
        // After pushad: [esp+0x18]=ecx(evIns), [esp+0x1C]=eax(stateByte), [esp+0x20]=retAddr
        push dword ptr [esp + 0x18]
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x28]
        call coopBDC7A0_should_suppress
        add esp, 12
        test eax, eax
        popad
        jz bdc7a_orig
        xor eax, eax
        ret
    bdc7a_orig:
        jmp dword ptr [g_bdc7aTramp]
    }
}
// B2c-138: defer enemy respawn (0x00D8172F, 0x00FF92B2) and bonfire regene (0x00E74440) until both players are seated.
static DWORD __cdecl coopD8172F_should_defer(DWORD ebxBonfire) {
    if (!g_coopBonfireSync || g_bfSyncCommitting || !coop_is_in_session()) return 0;
    DWORD id = 0;
    if (diag_rd32(ebxBonfire + 0x18, &id) && id) g_bfLastEntityId = id;
    static DWORD lastLogId = 0xFFFFFFFF;
    static DWORD lastLogTick = 0;
    DWORD now = GetTickCount();
    if (lastLogId != id || (now - lastLogTick) > 1500) {
        lastLogId = id; lastLogTick = now;
        logf("BONFIRE-DEFER D8172F waiting for peer bonfireId=%08X (B2c-138)", id);
    }
    return 1;
}
__declspec(naked) static void coopD8172F_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x10]
        call coopD8172F_should_defer
        add esp, 4
        test eax, eax
        popad
        jz bf_d8_orig
        jmp dword ptr [kD8172FSkip]
    bf_d8_orig:
        jmp dword ptr [g_d8172fTramp]
    }
}
static DWORD __cdecl coopFF92B2_should_defer(DWORD esiBonfireId) {
    if (!g_coopBonfireSync || g_bfSyncCommitting || !coop_is_in_session()) return 0;
    if (esiBonfireId) g_bfLastEntityId = esiBonfireId;
    static DWORD lastLogTick = 0;
    DWORD now = GetTickCount();
    if ((now - lastLogTick) > 1500) {
        lastLogTick = now;
        logf("BONFIRE-DEFER FF92B2 waiting for peer bonfireId=%08X (B2c-138)", esiBonfireId);
    }
    return 1;
}
__declspec(naked) static void coopFF92B2_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x04]
        call coopFF92B2_should_defer
        add esp, 4
        test eax, eax
        popad
        jz bf_ff_orig
        jmp dword ptr [kFF92B2Skip]
    bf_ff_orig:
        jmp dword ptr [g_ff92b2Tramp]
    }
}
static DWORD __cdecl coopE74440_should_defer(DWORD retAddr, DWORD estusCount) {
    if (!g_coopBonfireSync || g_bfSyncCommitting) return 0;
    if (retAddr != 0x00D8163A && retAddr != 0x00FF92A4) return 0;
    if (!coop_is_in_session()) return 0;
    if (estusCount >= 5 && estusCount <= 20) g_bfPendingEstus = estusCount;
    static DWORD lastLogTick = 0;
    DWORD now = GetTickCount();
    if ((now - lastLogTick) > 1500) {
        lastLogTick = now;
        logf("BONFIRE-DEFER E74440 estus=%u waiting for peer (B2c-138)", (unsigned)estusCount);
    }
    return 1;
}
__declspec(naked) static void coopE74440_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x1C]
        push dword ptr [esp + 0x24]
        call coopE74440_should_defer
        add esp, 8
        test eax, eax
        popad
        jz bf_e7_orig
        xor eax, eax
        ret
    bf_e7_orig:
        jmp dword ptr [g_e74440Tramp]
    }
}
static BYTE *g_726eTramp = NULL;
static void diag726E80_log(DWORD edi2, DWORD argStruct) {
    static int n = 0;
    n++;
    if (n > 30 && (n % 600) != 0) return;
    DWORD s0 = 0, s1 = 0, s2 = 0, s3 = 0, vb = 0, ve = 0;
    if (argStruct) {
        diag_rd32(argStruct, &s0); diag_rd32(argStruct + 4, &s1);
        diag_rd32(argStruct + 8, &s2); diag_rd32(argStruct + 0xC, &s3);
    }
    if (edi2) { diag_rd32(edi2 + 0x28, &vb); diag_rd32(edi2 + 0x2C, &ve); }
    int cnt = (vb && ve >= vb && ((ve - vb) & 3) == 0 && (ve - vb) < 0x1000) ? (int)((ve - vb) >> 2) : -1;
    DWORD cand0 = 0;
    if (cnt > 0) diag_rd32(vb, &cand0);
    logf("DIAG726E80 #%d edi2=%08X st=%08X/%08X/%08X/%08X vecB=%08X vecE=%08X cnt=%d cand0=%08X tid=%lu", n, edi2, s0, s1, s2, s3, vb, ve, cnt, cand0, GetCurrentThreadId());
}
__declspec(naked) static void diag726E80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x1C]
        call diag726E80_log
        add esp, 8
        popad
        jmp dword ptr [g_726eTramp]
    }
}
static BYTE *g_dd4e3Tramp = NULL;
static void diagDD4E30_log(DWORD chr, DWORD posObj) {
    static int logged = 0;
    DWORD a = 0, localChr = 0;
    diag_rd32(0x013DFC64, &a);
    if (a) diag_rd32(a + 0x3C, &localChr);
    if (chr && chr == localChr) return;
    if (logged >= 20) return;
    logged++;
    DWORD kind = 0xFF, sess = 0, id8C = 0, posVec = 0;
    if (chr) {
        diag_rd32(chr + 0x70, &kind);
        diag_rd32(chr + 0x130, &sess);
        diag_rd32(chr + 0x8C, &id8C);
    }
    if (posObj) diag_rd32(posObj + 0xD0, &posVec);
    logf("DIAGDD4E30 #%d chr=%08X local=%08X kind70=%d sess130=%08X id8C=%08X posObj=%08X posVecD0=%08X tid=%lu", logged, chr, localChr, (int)(kind & 0xFF), sess, id8C, posObj, posVec, GetCurrentThreadId());
}
__declspec(naked) static void diagDD4E30_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x04]
        call diagDD4E30_log
        add esp, 8
        popad
        jmp dword ptr [g_dd4e3Tramp]
    }
}
// B2c-13: descB getter crash guard (0xB31890: eax=[ecx+0xC]; eax=[eax+0x6C]-1).
static BYTE *g_b3189Tramp = NULL;
static void diagB31890_log(DWORD ecxReg) {
    static int n = 0;
    n++;
    if (n > 300 && (n % 100) != 0) return;
    DWORD f0c = 0;
    diag_rd32(ecxReg + 0xC, &f0c);
    logf("DIAGB31890 #%d obj=%08X field0C=%08X", n, ecxReg, (unsigned)f0c);
}
static void diagB31890_guardlog() {
    logf("GETTER-GUARD obj field0C null -> return 0");
}
__declspec(naked) static void diagB31890_hook() {
    __asm {
        pushad
        mov eax, [esp + 0x18]
        cmp dword ptr [eax + 0x0C], 0x10000
        jae normalg
        call diagB31890_guardlog
        popad
        xor eax, eax
        ret
normalg:
        push dword ptr [esp + 0x18]
        call diagB31890_log
        add esp, 4
        popad
        jmp dword ptr [g_b3189Tramp]
    }
}
// B2c-118: real ChrIns lookup/spawn instrumentation.
// DC9100 (ChrMan handle lookup via 100E200 case2), DCB480 (dynamic ChrIns alloc+init),
// DCB4D0 (descriptor wrapper), DCA210 (0x300-byte ChrIns pool alloc), DD2310 (state-3 spawn).
static BYTE *g_dc91Tramp = NULL;
static BYTE *g_dcb48Tramp = NULL;
static BYTE *g_dcb4dTramp = NULL;
static BYTE *g_dca21Tramp = NULL;
static BYTE *g_dd231Tramp = NULL;
static volatile LONG g_dc91Calls = 0;
static DWORD g_dc91LastThis = 0, g_dc91LastHandle = 0;
static DWORD g_dc91SeenH[160] = {0};
static DWORD g_dc91SeenR[160] = {0};
static int g_dc91SeenN = 0;
static int g_dc91LogN = 0, g_dc91MissN = 0;
static void diagDC9100_pre(DWORD thisPtr, DWORD handle) {
    LONG n = InterlockedIncrement(&g_dc91Calls);
    g_dc91LastThis = thisPtr;
    g_dc91LastHandle = handle;
    if (n <= 16) logf("DIAGDC9100 PRE #%ld this=%08X handle=%08X tid=%lu", n, thisPtr, handle, GetCurrentThreadId());
}
static void diagDC9100_post(DWORD res) {
    DWORD h = g_dc91LastHandle, t = g_dc91LastThis;
    int known = 0;
    for (int i = 0; i < g_dc91SeenN; i++) {
        if (g_dc91SeenH[i] == h && g_dc91SeenR[i] == res) { known = 1; break; }
    }
    if (!known && g_dc91SeenN < 160) { g_dc91SeenH[g_dc91SeenN] = h; g_dc91SeenR[g_dc91SeenN] = res; g_dc91SeenN++; }
    if (!known && res != 0 && g_dc91LogN < 160) {
        g_dc91LogN++;
        DWORD vt = 0, h4 = 0, f70 = 0, f130 = 0;
        diag_rd32(res, &vt);
        diag_rd32(res + 4, &h4);
        diag_rd32(res + 0x70, &f70);
        diag_rd32(res + 0x130, &f130);
        logf("DIAGDC9100 HIT #%d this=%08X handle=%08X slot=%08X vt=%08X h4=%08X f70=%08X f130=%08X", g_dc91LogN, t, h, res, vt, h4, f70, f130);
    } else if (!known && res == 0 && g_dc91MissN < 12) {
        g_dc91MissN++;
        logf("DIAGDC9100 MISS #%d this=%08X handle=%08X", g_dc91MissN, t, h);
    }
}
__declspec(naked) static void diagDC9100_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x0C]
        push dword ptr [esp + 0x20]
        call diagDC9100_pre
        add esp, 8
        popad
        call dword ptr [g_dc91Tramp]
        pushad
        push dword ptr [esp + 0x1C]
        call diagDC9100_post
        add esp, 4
        popad
        ret
    }
}
static DWORD g_dcb48LastDesc = 0;
static DWORD g_dca210Last = 0, g_dca210LastMan = 0;
static void diagDCB480_pre(DWORD man, DWORD desc, DWORD retAddr) {
    static int n = 0;
    n++;
    g_dcb48LastDesc = desc;
    if (n > 60) return;
    DWORD d[12] = {0};
    if (desc) for (int i = 0; i < 12; i++) diag_rd32(desc + i * 4, &d[i]);
    logf("DIAGDCB480 PRE #%d man=%08X desc=%08X ret=%08X d=%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X tid=%lu",
         n, man, desc, retAddr, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], GetCurrentThreadId());
}
__declspec(naked) static void diagDCB480_hook() {  // B2c-131: tail-jmp (00DCB480 is ret 4)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x28]
        push dword ptr [esp + 0x24]
        call diagDCB480_pre
        add esp, 12
        popad
        jmp dword ptr [g_dcb48Tramp]
    }
}
static void diagDCA210_pre(DWORD man) { g_dca210LastMan = man; }
static void diagDCA210_post(DWORD chr) {
    static int n = 0;
    g_dca210Last = chr;
    n++;
    if (n > 80) return;
    DWORD h0 = 0, f190 = 0, f194 = 0, f2f0 = 0, f2fc = 0;
    if (chr) {
        diag_rd32(chr, &h0);
        diag_rd32(chr + 0x190, &f190);
        diag_rd32(chr + 0x194, &f194);
        diag_rd32(chr + 0x2f0, &f2f0);
        diag_rd32(chr + 0x2fc, &f2fc);
    }
    logf("DIAGDCA210 #%d man=%08X chr=%08X chr0=%08X c190=%08X c194=%02X c2f0=%08X c2fc=%08X tid=%lu",
         n, g_dca210LastMan, chr, h0, f190, f194 & 0xFF, f2f0, f2fc, GetCurrentThreadId());
}
__declspec(naked) static void diagDCA210_hook() {
    __asm {
        pushad
        push dword ptr [esp + 4]
        call diagDCA210_pre
        add esp, 4
        popad
        call dword ptr [g_dca21Tramp]
        pushad
        push dword ptr [esp + 0x1C]
        call diagDCA210_post
        add esp, 4
        popad
        ret
    }
}
static void diagDCB4D0_pre(DWORD a1, DWORD a2, DWORD retAddr) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD d[12] = {0};
    if (a2) for (int i = 0; i < 12; i++) diag_rd32(a2 + i * 4, &d[i]);
    logf("DIAGDCB4D0 PRE #%d a1=%08X a2=%08X ret=%08X d=%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X/%08X tid=%lu",
         n, a1, a2, retAddr, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], d[8], d[9], d[10], d[11], GetCurrentThreadId());
}
__declspec(naked) static void diagDCB4D0_hook() {  // B2c-131: tail-jmp (00DCB4D0 is ret 8)
    __asm {
        pushad
        push dword ptr [esp + 0x20]
        push dword ptr [esp + 0x2C]
        push dword ptr [esp + 0x2C]
        call diagDCB4D0_pre
        add esp, 12
        popad
        jmp dword ptr [g_dcb4dTramp]
    }
}
static void diagDD2310_pre(DWORD a1, DWORD a2, DWORD a3, DWORD retAddr, DWORD esiV) {
    static int n = 0;
    n++;
    if (n > 60) return;
    DWORD f70 = 0, f130 = 0, f84 = 0, f150 = 0, f270 = 0, fD0 = 0, a30 = 0, a10 = 0;
    if (a1) {
        diag_rd32(a1 + 0x70, &f70);
        diag_rd32(a1 + 0x130, &f130);
        diag_rd32(a1 + 0x84, &f84);
        diag_rd32(a1 + 0x150, &f150);
        diag_rd32(a1 + 0x270, &f270);
        diag_rd32(a1 + 0xD0, &fD0);
        diag_rd32(a1 + 0x10, &a10);
    }
    if (a3) diag_rd32(a3, &a30);
    logf("DIAGDD2310 PRE #%d a1=%08X a2=%08X a3=%08X ret=%08X esi=%08X f10=%08X f70=%d f84=%08X f130=%08X f150=%08X f270=%02X fD0=%08X a30=%08X tid=%lu",
         n, a1, a2, a3, retAddr, esiV, a10, (int)(f70 & 0xFF), f84, f130, f150, f270 & 0xFF, fD0, a30, GetCurrentThreadId());
}
__declspec(naked) static void diagDD2310_hook() {  // B2c-131: tail-jmp (00DD2310 is ret 0xC)
    __asm {
        pushad
        push dword ptr [esp + 4]
        push dword ptr [esp + 0x24]
        push dword ptr [esp + 0x34]
        push dword ptr [esp + 0x34]
        push dword ptr [esp + 0x34]
        call diagDD2310_pre
        add esp, 0x14
        popad
        jmp dword ptr [g_dd231Tramp]
    }
}
// B2c-139: Undead Asylum (m18_01_00_00) negative playRegionId -> 181000 so White Sign Soapstone, visibility, and summoning work.
static BYTE *g_e97387Tramp = NULL;
static DWORD __cdecl coop_asylum_playregion_fix(DWORD chrIns, DWORD rawRegion) {
    if (!g_coopAsylum) return rawRegion;
    if ((int)rawRegion >= 0) return rawRegion;
    DWORD wcm = 0, playerIns = 0;
    if (!diag_rd32(0x013DFC64, &wcm) || wcm <= 0x10000 || wcm >= 0x7FFF0000) return rawRegion;
    if (!diag_rd32(wcm + 0x3C, &playerIns) || chrIns != playerIns) return rawRegion;
    DWORD mapId = 0;
    if (!diag_rd32(chrIns + 0x448, &mapId)) return rawRegion;
    if (((mapId >> 16) & 0xFFFF) == 0x1201) {
        static volatile LONG s_asylumLog = 0;
        if (InterlockedIncrement(&s_asylumLog) <= 3)
            logf("COOP-ASYLUM playRegion %d -> 181000 mapId=%08X (B2c-139)", (int)rawRegion, mapId);
        return 181000;
    }
    return rawRegion;
}
__declspec(naked) static void coopE97387_hook() {
    __asm {
        pushfd
        push ecx
        push edx
        push eax
        push edi
        call coop_asylum_playregion_fix
        add esp, 8
        pop edx
        pop ecx
        popfd
        jmp dword ptr [g_e97387Tramp]
    }
}
// B2c-141: Remove boss-defeat phantom banish (intercept 2003[12] BlockClear2 at 0x00D8EE80)
static BYTE *g_d8ee80Tramp = NULL;
static DWORD __cdecl coopD8EE80_handle(DWORD proxy, DWORD eventId, DWORD bossEntityId) {
    if (!g_coopNoBossKick || eventId != 0x00000FD2) return 0;
    typedef BYTE (__cdecl *pfnByte0)();
    typedef void (__cdecl *pfnVoid0)();
    typedef DWORD (__cdecl *pfnDword0)();
    typedef void (__stdcall *pfnVoid1)(int);
    typedef void (__stdcall *pfnMultiBonus)(DWORD, float, int);
    typedef int (__stdcall *pfnVowNum)(int, int);
    typedef BYTE (__stdcall *pfnRateItem)(int);
    typedef BYTE (__thiscall *pfnLuaCallStart)(void *, int, int);
    __try {
        bool isWhite = (((pfnByte0)0x00D89B50)() != 0);
        if (!coop_is_in_session() && !isWhite) return 0;
        ((pfnVoid0)0x00D869C0)();                   // ClearBossGauge()
        ((pfnVoid1)0x00D87070)(1);                  // SetTextEffect(TEXT_TYPE_KillDemon)
        ((pfnVoid1)0x00D88010)((int)bossEntityId);  // SetClearBonus(bossEntityId)
        ((pfnVoid0)0x00D870C0)();                   // AddBlockClearBonus()
        if (isWhite) {
            ((pfnVoid0)0x00D87E10)();               // IncrementCoopPlaySuccessCount()
            DWORD myId = ((pfnDword0)0x00D86EB0)(); // GetLocalPlayerId()
            ((pfnMultiBonus)0x00D88100)(myId, 0.0f, 1); // CalcExcuteMultiBonus (+1 soft Humanity)
            if (proxy > 0x10000 && proxy < 0x7FFF0000)
                ((pfnLuaCallStart)0x00D8EED0)((void *)(ULONG_PTR)proxy, 4055, 1); // WhiteReviveCount
        }
        if (((pfnVowNum)0x00D87FE0)(3, 1) > 0)
            ((pfnRateItem)0x00D8F1D0)(5030);        // Sunlight Medal
        ((pfnVoid0)0x00D87AB0)();                   // SaveRequest_Profile()
        logf("COOP-BOSS-CLEAR handled bossId=%d isWhite=%d (no kick/warp, B2c-141)", (int)bossEntityId, isWhite ? 1 : 0);
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        logf("COOP-BOSS-CLEAR exception bossId=%d (B2c-141)", (int)bossEntityId);
        return 0;
    }
}
__declspec(naked) static void coopD8EE80_hook() {
    __asm {
        pushad
        push dword ptr [esp + 0x28]   // bossEntityId
        push dword ptr [esp + 0x28]   // eventId (was +0x24)
        push dword ptr [esp + 0x20]   // ecx = proxy (was +0x18)
        call coopD8EE80_handle
        add esp, 12
        test eax, eax
        popad
        jz d8ee80_orig
        mov al, 1
        ret 8
    d8ee80_orig:
        jmp dword ptr [g_d8ee80Tramp]
    }
}

// B2c-141: Allow Guest / White Phantom (chrType == 1) to interact with & rest at Bonfires
static BYTE *g_d71310Tramp = NULL;
static BYTE *g_e74a8fTramp = NULL;
static BYTE *g_c69340Tramp = NULL;
static const DWORD kE74A8FSkip = 0x00E74A96;

__declspec(naked) static DWORD talk_get_bonfire_id_call(DWORD talkerObj) {
    __asm {
        mov eax, dword ptr [esp + 4]
        mov ecx, 0x00D6EA30
        call ecx
        ret
    }
}

static void __cdecl coopD71310_post(DWORD ediTalkCond) {
    if (!g_coopBonfire || ediTalkCond <= 0x10000 || ediTalkCond >= 0x7FFF0000) return;
    BYTE blocked = 0;
    __try { blocked = *(BYTE *)(ULONG_PTR)(ediTalkCond + 0x19); } __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    if (!blocked) return;
    DWORD wcm = 0, playerIns = 0, chrType = 0xFFFFFFFF;
    if (!diag_rd32(0x013DFC64, &wcm) || wcm <= 0x10000 || wcm >= 0x7FFF0000) return;
    if (!diag_rd32(wcm + 0x3C, &playerIns) || playerIns <= 0x10000 || playerIns >= 0x7FFF0000) return;
    if (!diag_rd32(playerIns + 0x70, &chrType) || chrType != 1) return;
    DWORD talkerObj = 0;
    if (!diag_rd32(ediTalkCond + 0x10, &talkerObj) || talkerObj <= 0x10000 || talkerObj >= 0x7FFF0000) return;
    DWORD bfId = 0xFFFFFFFF;
    __try { bfId = talk_get_bonfire_id_call(talkerObj); } __except (EXCEPTION_EXECUTE_HANDLER) { return; }
    if (bfId == 0xFFFFFFFF) return;
    __try { *(BYTE *)(ULONG_PTR)(ediTalkCond + 0x19) = 0; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    static DWORD lastLogTick = 0;
    DWORD now = GetTickCount();
    if ((now - lastLogTick) > 3000u) {
        lastLogTick = now;
        logf("BONFIRE-GUEST unblocked bonfireId=%08X (B2c-141)", bfId);
    }
}

__declspec(naked) static void coopD71310_hook() {
    __asm {
        call dword ptr [g_d71310Tramp]
        pushad
        push edi
        call coopD71310_post
        add esp, 4
        popad
        ret
    }
}

static DWORD __cdecl coopE74A8F_should_skip(DWORD esiPlayerIns) {
    if (!g_coopBonfire || !coop_is_in_session()) return 0;
    DWORD chrType = 0;
    if (diag_rd32(esiPlayerIns + 0x70, &chrType) && chrType == 1) {
        logf("BONFIRE-GUEST preserved chrType=1 on Reverse Hollowing (B2c-141)");
        return 1;
    }
    return 0;
}
__declspec(naked) static void coopE74A8F_hook() {
    __asm {
        pushad
        push esi
        call coopE74A8F_should_skip
        add esp, 4
        test eax, eax
        popad
        jz e74a8f_orig
        jmp dword ptr [kE74A8FSkip]
    e74a8f_orig:
        jmp dword ptr [g_e74a8fTramp]
    }
}

static DWORD __cdecl coopC69340_should_block() {
    if (!g_coopBonfire || !coop_is_in_session()) return 0;
    DWORD wcm = 0, playerIns = 0, chrType = 0;
    if (!diag_rd32(0x013DFC64, &wcm) || wcm <= 0x10000 || wcm >= 0x7FFF0000) return 0;
    if (!diag_rd32(wcm + 0x3C, &playerIns) || playerIns <= 0x10000 || playerIns >= 0x7FFF0000) return 0;
    if (diag_rd32(playerIns + 0x70, &chrType) && chrType == 1) {
        logf("BONFIRE-GUEST blocked Warp menu in co-op session (B2c-141)");
        return 1;
    }
    return 0;
}
__declspec(naked) static void coopC69340_hook() {
    __asm {
        pushad
        call coopC69340_should_block
        test eax, eax
        popad
        jz c69340_orig
        ret
    c69340_orig:
        jmp dword ptr [g_c69340Tramp]
    }
}

// B2c-142: text-input / key-rebind heartbeat hooks (suppress T mute toggle while typing name or rebinding keys)
static BYTE *g_c45f1cTramp = NULL;
static BYTE *g_c39002Tramp = NULL;
static const DWORD kC45F1CRet = 0x00C45F22;
static const DWORD kC39002Ret = 0x00C39008;
__declspec(naked) static void coopC45F1C_hook() {
    __asm {
        pushfd
        inc dword ptr [g_textInputHeartbeat]
        popfd
        mov ecx, dword ptr ds:[0x013DAA88]
        push dword ptr [kC45F1CRet]
        ret
    }
}
__declspec(naked) static void coopC39002_hook() {
    __asm {
        pushfd
        inc dword ptr [g_textInputHeartbeat]
        popfd
        mov ecx, dword ptr ds:[0x013DAA88]
        push dword ptr [kC39002Ret]
        ret
    }
}

static void install_peer_hooks() {
    // B2c-132: 22 essential functional / capture / crash-guard hooks (ALWAYS installed).
    static const BYTE kpeer[7] = {0x6A, 0xFF, 0x68, 0xF4, 0xEB, 0x09, 0x01};
    install_one_hook(0x00C15610, kpeer, 7, (void *)peer_tick_hook, &g_peerTramp, "PEERC15610");
    static const BYTE kb2b820[7] = {0x6A, 0xFF, 0x68, 0xC8, 0xA3, 0x07, 0x01};
    install_one_hook(0x00B2B820, kb2b820, 7, (void *)diagB2B820_hook, &g_b2b820Tramp, "DIAGB2B820");
    static const BYTE kc154[8] = {0x51, 0x53, 0x55, 0x56, 0x8B, 0x74, 0x24, 0x18};
    install_one_hook(0x00C15400, kc154, 8, (void *)diagC15400_hook, &g_c154Tramp, "DIAGC15400");
    static const BYTE kb26c[8] = {0x83, 0xEC, 0x30, 0x55, 0x8B, 0x6C, 0x24, 0x38};
    install_one_hook(0x00B26CF0, kb26c, 8, (void *)diagB26CF0_hook, &g_b26cTramp, "DIAGB26CF0");
    static const BYTE kb341[6] = {0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x20};
    install_one_hook(0x00B341D0, kb341, 6, (void *)diagB341D0_hook, &g_b341Tramp, "DIAGB341D0");
    static const BYTE kb2da[8] = {0x53, 0x8A, 0x5C, 0x24, 0x08, 0x56, 0x8B, 0xF1};
    install_one_hook(0x00B2DA10, kb2da, 8, (void *)diagB2DA10_hook, &g_b2da10Tramp, "DIAGB2DA10");
    static const BYTE kb340[6] = {0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x20};
    install_one_hook(0x00B34040, kb340, 6, (void *)diagB34040_hook, &g_b3404Tramp, "DIAGB34040");
    static const BYTE kb3189[8] = {0x8B, 0x41, 0x0C, 0x8B, 0x40, 0x6C, 0x48, 0xC3};
    install_one_hook(0x00B31890, kb3189, 8, (void *)diagB31890_hook, &g_b3189Tramp, "DIAGB31890");
    static const BYTE kb336[8] = {0x83, 0xEC, 0x34, 0xA1, 0x04, 0x9E, 0x33, 0x01};
    install_one_hook(0x00B336F0, kb336, 8, (void *)diagB336F0_hook, &g_b336Tramp, "DIAGB336F0");
    static const BYTE kc141[7] = {0x80, 0x8E, 0x8B, 0x00, 0x00, 0x00, 0x01};
    install_one_hook(0x00C141FE, kc141, 7, (void *)diagC141FE_hook, &g_c141Tramp, "DIAGC141FE");
    static const BYTE kdda65[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DDA650, kdda65, 6, (void *)diagDDA650_hook, &g_dda65Tramp, "DIAGDDA650");
    static const BYTE kddc34[5] = {0x83, 0xEC, 0x14, 0x53, 0x55};
    install_one_hook(0x00DDC340, kddc34, 5, (void *)diagDDC340_hook, &g_ddc34Tramp, "DIAGDDC340");
    static const BYTE kd5611[7] = {0x6A, 0xFF, 0x68, 0xA2, 0x0D, 0x0A, 0x01};
    install_one_hook(0x00D56110, kd5611, 7, (void *)diagD56110_hook, &g_d5611Tramp, "DIAGD56110");
    static const BYTE k720b[7] = {0x6A, 0xFF, 0x68, 0x3B, 0x42, 0x06, 0x01};
    install_one_hook(0x00720B80, k720b, 7, (void *)diag720B80_hook, &g_720bTramp, "DIAG720B80");
    static const BYTE k732a[6] = {0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08};
    install_one_hook(0x00732A40, k732a, 6, (void *)diag732A40_hook, &g_732aTramp, "DIAG732A40X");
    static const BYTE k704160[7] = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x00704160, k704160, 7, (void *)diag704160_hook, &g_704160Tramp, "DIAG704160");
    static const BYTE kd913[6] = {0x8B, 0x0D, 0xD0, 0xAA, 0x3D, 0x01};
    install_one_hook(0x00D91330, kd913, 6, (void *)diagD91330_hook, &g_d913Tramp, "DIAGD91330");
    static const BYTE kd914[7] = {0x8B, 0x4E, 0x08, 0xD9, 0x44, 0x24, 0x24};
    install_one_hook(0x00D91480, kd914, 7, (void *)diagD91480_hook, &g_d914Tramp, "DIAGD91480");
    static const BYTE kd913f[7] = {0x8B, 0x6E, 0x08, 0x80, 0x7D, 0x12, 0x01};
    install_one_hook(0x00D913F0, kd913f, 7, (void *)diagD913F0_hook, &g_d913fTramp, "DIAGD913F0");
    static const BYTE kd9149[7] = {0x8B, 0x6E, 0x08, 0x80, 0x7D, 0x10, 0x00};
    install_one_hook(0x00D91497, kd9149, 7, (void *)diagD91497_hook, &g_d91497Tramp, "DIAGD91497");
    static const BYTE kd91536[6] = {0x83, 0xC4, 0x10, 0xC2, 0x08, 0x00};
    install_one_hook(0x00D91536, kd91536, 6, (void *)diagD91536_hook, &g_d91536Tramp, "DIAGD91536");
    static const BYTE kddbcx[6] = {0x8B, 0xE5, 0x5D, 0xC2, 0x04, 0x00};
    install_one_hook(0x00DDBE9D, kddbcx, 6, (void *)diagDDBCC0Exit_hook, &g_ddbcxTramp, "DIAGDDBCC0X");
    static const BYTE kbdc7a[5] = {0x83, 0xEC, 0x1C, 0xD9, 0xEE};
    install_one_hook(0x00BDC7A0, kbdc7a, 5, (void *)coopBDC7A0_hook, &g_bdc7aTramp, "COOPBDC7A0");
    static const BYTE kd8172f[10] = {0xC7, 0x80, 0xCC, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    install_one_hook(0x00D8172F, kd8172f, 10, (void *)coopD8172F_hook, &g_d8172fTramp, "COOPD8172F");
    static const BYTE kff92b2[10] = {0xC7, 0x80, 0xCC, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    install_one_hook(0x00FF92B2, kff92b2, 10, (void *)coopFF92B2_hook, &g_ff92b2Tramp, "COOPFF92B2");
    static const BYTE ke74440[5] = {0x51, 0x53, 0x56, 0x8B, 0xF0};
    install_one_hook(0x00E74440, ke74440, 5, (void *)coopE74440_hook, &g_e74440Tramp, "COOPE74440");
    static const BYTE k139_e97387[6] = {0x89, 0x87, 0x84, 0x02, 0x00, 0x00};
    install_one_hook(0x00E97387, k139_e97387, 6, (void *)coopE97387_hook, &g_e97387Tramp, "COOPE97387");
    static const BYTE k141_d8ee80[8] = {0x8B, 0x44, 0x24, 0x08, 0x8B, 0x54, 0x24, 0x04};
    install_one_hook(0x00D8EE80, k141_d8ee80, 8, (void *)coopD8EE80_hook, &g_d8ee80Tramp, "COOPD8EE80");
    static const BYTE k141_d71310[7] = {0x56, 0x8B, 0x35, 0x64, 0xFC, 0x3D, 0x01};
    install_one_hook(0x00D71310, k141_d71310, 7, (void *)coopD71310_hook, &g_d71310Tramp, "COOPD71310");
    static const BYTE k141_e74a8f[7] = {0xC7, 0x46, 0x70, 0x00, 0x00, 0x00, 0x00};
    install_one_hook(0x00E74A8F, k141_e74a8f, 7, (void *)coopE74A8F_hook, &g_e74a8fTramp, "COOPE74A8F");
    static const BYTE k141_c69340[7] = {0x57, 0x8B, 0x3D, 0x00, 0xAD, 0x3D, 0x01};
    install_one_hook(0x00C69340, k141_c69340, 7, (void *)coopC69340_hook, &g_c69340Tramp, "COOPC69340");
    static const BYTE k142_c45f1c[6] = {0x8B, 0x0D, 0x88, 0xAA, 0x3D, 0x01};
    install_one_hook(0x00C45F1C, k142_c45f1c, 6, (void *)coopC45F1C_hook, &g_c45f1cTramp, "COOPC45F1C");
    static const BYTE k142_c39002[6] = {0x8B, 0x0D, 0x88, 0xAA, 0x3D, 0x01};
    install_one_hook(0x00C39002, k142_c39002, 6, (void *)coopC39002_hook, &g_c39002Tramp, "COOPC39002");
    if (!g_diagHooks) return;  // B2c-132: skip 163 pure-diagnostic hooks (incl. k127_-k130_) in lean mode
    static const BYTE kc14d[7] = {0x6A, 0xFF, 0x68, 0x85, 0xAE, 0x08, 0x01};
    install_one_hook(0x00C14DF0, kc14d, 7, (void *)diagC14DF0_hook, &g_c14dTramp, "DIAGC14DF0");
    static const BYTE kb299[5] = {0x8B, 0x44, 0x24, 0x08, 0x53};
    install_one_hook(0x00B29980, kb299, 5, (void *)diagB29980_hook, &g_b299Tramp, "DIAGB29980");
    static const BYTE kb2b3[9] = {0x8B, 0x44, 0x24, 0x08, 0x53, 0x8B, 0x5C, 0x24, 0x10};
    install_one_hook(0x00B2B3F0, kb2b3, 9, (void *)diagB2B3F0_hook, &g_b2b3Tramp, "DIAGB2B3F0");
    static const BYTE k707b[7] = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x00707B80, k707b, 7, (void *)diag707B80_hook, &g_707bTramp, "DIAG707B80");
    static const BYTE kfcd4[14] = {0x8B, 0x54, 0x24, 0x38, 0x39, 0x54, 0x24, 0x14, 0x8B, 0x35, 0x24, 0x08, 0x3E, 0x01};
    install_one_hook(0x00FCD415, kfcd4, 14, (void *)diagFCD415_hook, &g_fcd415Tramp, "DIAGFCD415");
    static const BYTE k7093[7] = {0x6A, 0xFF, 0x68, 0x78, 0x52, 0x06, 0x01};
    install_one_hook(0x007093B0, k7093, 7, (void *)diag7093_hook, &g_7093Tramp, "DIAG7093B0");
    static const BYTE k7288[7] = {0x56, 0x8B, 0xF1, 0x80, 0x7E, 0x05, 0x00};
    install_one_hook(0x007288E0, k7288, 7, (void *)diag7288_hook, &g_7288Tramp, "DIAG7288E0");
    static const BYTE k707c[7] = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x00707C10, k707c, 7, (void *)diag707C10_hook, &g_707cTramp, "DIAG707C10");
    install_one_hook(0x00707CA0, k707c, 7, (void *)diag707CA0_hook, &g_707caTramp, "DIAG707CA0");
    static const BYTE k7447[7] = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x007447D0, k7447, 7, (void *)diag7447_hook, &g_7447Tramp, "DIAG7447D0");
    static const BYTE k72a4[8] = {0x8B, 0x44, 0x24, 0x0C, 0x8B, 0x54, 0x24, 0x08};
    install_one_hook(0x0072A410, k72a4, 8, (void *)diag72A410_hook, &g_72a4Tramp, "DIAG72A410");
    static const BYTE kb2558[8] = {0x8B, 0x44, 0x24, 0x04, 0x83, 0xEC, 0x54, 0x56};
    install_one_hook(0x00B25580, kb2558, 8, (void *)diagB25580_hook, &g_b2558Tramp, "DIAGB25580");
    static const BYTE kb2625[10] = {0x83, 0xEC, 0x08, 0x56, 0x8B, 0xF1, 0x8B, 0x4C, 0x24, 0x10};
    install_one_hook(0x00B26250, kb2625, 10, (void *)diagB26250_hook, &g_b2625Tramp, "DIAGB26250");
    static const BYTE kb2c2[6] = {0x83, 0xEC, 0x28, 0x56, 0x8B, 0xF1};
    install_one_hook(0x00B2C220, kb2c2, 6, (void *)diagB2C220_hook, &g_b2c220Tramp, "DIAGB2C220");
    static const BYTE kc11f[5] = {0x53, 0x57, 0x66, 0x8B, 0xF8};
    install_one_hook(0x00C11FD0, kc11f, 5, (void *)diagC11FD0_hook, &g_c11fTramp, "DIAGC11FD0");
    static const BYTE kc136[6] = {0xC7, 0x00, 0xFC, 0xCB, 0x22, 0x01};
    install_one_hook(0x00C136E0, kc136, 6, (void *)diagC136E0_hook, &g_c136Tramp, "DIAGC136E0");
    static const BYTE k46b6[6] = {0x8B, 0x08, 0x8B, 0x44, 0x24, 0x04};
    install_one_hook(0x0046B670, k46b6, 6, (void *)diag46B670_hook, &g_46b6Tramp, "DIAG46B670");
    static const BYTE kae50[8] = {0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x20};
    install_one_hook(0x00AE501C, kae50, 8, (void *)diagAE501C_hook, &g_ae50Tramp, "DIAGAE501C");
    static const BYTE kfcb3[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00FCB320, kfcb3, 6, (void *)diagFCB320_hook, &g_fcb3Tramp, "DIAGFCB320");
    static const BYTE kfcb0[8] = {0x83, 0xEC, 0x34, 0xA1, 0x24, 0x08, 0x3E, 0x01};
    install_one_hook(0x00FCB040, kfcb0, 8, (void *)diagFCB040_hook, &g_fcb0Tramp, "DIAGFCB040");
    static const BYTE kfcaf[7] = {0x6A, 0xFF, 0x68, 0x5C, 0xAA, 0x08, 0x01};
    install_one_hook(0x00FCAF20, kfcaf, 7, (void *)diagFCAF20_hook, &g_fcafTramp, "DIAGFCAF20");
    static const BYTE kc14c[7] = {0x6A, 0xFF, 0x68, 0x44, 0xAE, 0x08, 0x01};
    install_one_hook(0x00C14C70, kc14c, 7, (void *)diagC14C70_hook, &g_c14cTramp, "DIAGC14C70");
    static const BYTE kc147[6] = {0x51, 0x53, 0x56, 0x57, 0x8B, 0xF8};
    install_one_hook(0x00C14790, kc147, 6, (void *)diagC14790_hook, &g_c147Tramp, "DIAGC14790");
    static const BYTE kc168[9] = {0x83, 0xEC, 0x30, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x48};
    install_one_hook(0x00C168E0, kc168, 9, (void *)diagC168E0_hook, &g_c168Tramp, "DIAGC168E0");
    static const BYTE k558230[9] = {0x8B, 0x4C, 0x24, 0x04, 0x57, 0x8B, 0x7C, 0x24, 0x10};
    install_one_hook(0x00558230, k558230, 9, (void *)diag558230_hook, &g_558230Tramp, "DIAG558230");
    static const BYTE k558150[10] = {0x83, 0xEC, 0x14, 0x83, 0x3D, 0x74, 0xB0, 0x30, 0x01, 0x02};
    install_one_hook(0x00558150, k558150, 10, (void *)diag558150_hook, &g_558150Tramp, "DIAG558150");
    static const BYTE kc14a[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8};
    install_one_hook(0x00C14A30, kc14a, 6, (void *)diagC14A30_hook, &g_c14aTramp, "DIAGC14A30");
    static const BYTE k5214[6] = {0x51, 0x53, 0x56, 0x8B, 0xF0, 0x57};
    install_one_hook(0x005214D0, k5214, 6, (void *)diag5214D0_hook, &g_5214Tramp, "DIAG5214D0");
    static const BYTE kc1458[5] = {0x83, 0xEC, 0x1C, 0x53, 0x56};
    install_one_hook(0x00C14580, kc1458, 5, (void *)diagC14580_hook, &g_c1458Tramp, "DIAGC14580");
    static const BYTE kc1411[9] = {0x53, 0x8B, 0x5C, 0x24, 0x08, 0x57, 0x8B, 0x79, 0x70};
    install_one_hook(0x00C14110, kc1411, 9, (void *)diagC14110_hook, &g_c1411Tramp, "DIAGC14110");
    static const BYTE kddc73[7] = {0x51, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x20};
    install_one_hook(0x00DDC730, kddc73, 7, (void *)diagDDC730_hook, &g_ddc73Tramp, "DIAGDDC730");
    static const BYTE kc1404[8] = {0x55, 0x8B, 0x6C, 0x24, 0x08, 0x8B, 0x45, 0x70};
    install_one_hook(0x00C14040, kc1404, 8, (void *)diagC14040_hook, &g_c1404Tramp, "DIAGC14040");
    static const BYTE kdda5[7] = {0x51, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x10};
    install_one_hook(0x00DDA5A0, kdda5, 7, (void *)diagDDA5A0_hook, &g_dda5Tramp, "DIAGDDA5A0");
    static const BYTE kddb1[7] = {0x6A, 0xFF, 0x68, 0x44, 0x62, 0x09, 0x01};
    install_one_hook(0x00DDB140, kddb1, 7, (void *)diagDDB140_hook, &g_ddb1Tramp, "DIAGDDB140");
    static const BYTE kddcea[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DDCEA0, kddcea, 6, (void *)diagDDCEA0_hook, &g_ddceaTramp, "DIAGDDCEA0");
    static const BYTE kddc1[6] = {0x51, 0x53, 0x8B, 0x5C, 0x24, 0x0C};
    install_one_hook(0x00DDC1E0, kddc1, 6, (void *)diagDDC1E0_hook, &g_ddc1Tramp, "DIAGDDC1E0");
    static const BYTE kddb6[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DDB6C0, kddb6, 6, (void *)diagDDB6C0_hook, &g_ddb6Tramp, "DIAGDDB6C0");
    static const BYTE kc13e6[5] = {0x53, 0x8B, 0x5C, 0x24, 0x08};
    install_one_hook(0x00C13E60, kc13e6, 5, (void *)diagC13E60_hook, &g_c13e6Tramp, "DIAGC13E60");
    static const BYTE kdd9d[5] = {0x55, 0x8B, 0x6C, 0x24, 0x0C};
    install_one_hook(0x00DD9D60, kdd9d, 5, (void *)diagDD9D60_hook, &g_dd9dTramp, "DIAGDD9D60");
    static const BYTE kd5d68[7] = {0x6A, 0xFF, 0x68, 0x2F, 0x2B, 0x08, 0x01};
    install_one_hook(0x00D5D680, kd5d68, 7, (void *)diagD5D680_hook, &g_d5d68Tramp, "DIAGD5D680");
    static const BYTE ktmpl[6] = {0x53, 0x8B, 0xDC, 0x83, 0xEC, 0x08};
    install_one_hook(0x00996D60, ktmpl, 6, (void *)diag996D60_hook, &g_tmplTramp, "DIAG996D60");
    static const BYTE kd5d2[9] = {0x83, 0xEC, 0x1C, 0xF3, 0x0F, 0x7E, 0x44, 0x24, 0x2C};
    install_one_hook(0x00D5D2E0, kd5d2, 9, (void *)diagD5D2E0_hook, &g_d5d2Tramp, "DIAGD5D2E0");
    static const BYTE k703ae[7] = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x00703AE0, k703ae, 7, (void *)diag703AE0_hook, &g_703aeTramp, "DIAG703AE0");
    static const BYTE k71bb[7] = {0x6A, 0xFF, 0x68, 0x78, 0x05, 0x05, 0x01};
    install_one_hook(0x0071BB00, k71bb, 7, (void *)diag71BB00_hook, &g_71bbTramp, "DIAG71BB00");
    static const BYTE k709c[7] = {0x6A, 0xFF, 0x68, 0xBB, 0x1D, 0x06, 0x01};
    install_one_hook(0x00709C00, k709c, 7, (void *)diag709C00_hook, &g_709cTramp, "DIAG709C00");
    static const BYTE k703b8[7] = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x00703B80, k703b8, 7, (void *)diag703B80_hook, &g_703bTramp, "DIAG703B80");
    // B2c-119: natural accept chain diagnostics.
    static const BYTE kd551f[7] = {0x6A, 0xFF, 0x68, 0x98, 0x53, 0x09, 0x01};
    install_one_hook(0x00D551F0, kd551f, 7, (void *)diagD551F0_hook, &g_d551fTramp, "DIAGD551F0");
    static const BYTE k722eb[7] = {0x6A, 0xFF, 0x68, 0x3B, 0x42, 0x06, 0x01};
    install_one_hook(0x00722EB0, k722eb, 7, (void *)diag722EB0_hook, &g_722ebTramp, "DIAG722EB0");
    static const BYTE k71bbd[7] = {0x6A, 0xFF, 0x68, 0x78, 0x05, 0x05, 0x01};
    install_one_hook(0x0071BBD0, k71bbd, 7, (void *)diag71BBD0_hook, &g_71bbdTramp, "DIAG71BBD0");
    static const BYTE k709ce[7] = {0x6A, 0xFF, 0x68, 0xBB, 0x1D, 0x06, 0x01};
    install_one_hook(0x00709CE0, k709ce, 7, (void *)diag709CE0_hook, &g_709ceTramp, "DIAG709CE0");
    // B2c-121: connect-queue purge diagnostics.
    static const BYTE k732b3[8] = {0x51, 0x56, 0x8B, 0xF1, 0x80, 0x7E, 0x49, 0x00};
    install_one_hook(0x00732B30, k732b3, 8, (void *)diag732B30_hook, &g_732b3Tramp, "DIAG732B30");
    // B2c-122: connectobj processor diagnostics.
    static const BYTE k71fd8[5] = {0x53, 0x56, 0x57, 0x8B, 0xF9};
    install_one_hook(0x0071FD80, k71fd8, 5, (void *)diag71FD80_hook, &g_71fd8Tramp, "DIAG71FD80");
    static const BYTE k71fe1[7] = {0x6A, 0xFF, 0x68, 0x8B, 0x40, 0x06, 0x01};
    install_one_hook(0x0071FE10, k71fe1, 7, (void *)diag71FE10_hook, &g_71fe1Tramp, "DIAG71FE10");
    static const BYTE k732e0[7] = {0x6A, 0xFF, 0x68, 0xCB, 0x4C, 0x06, 0x01};
    install_one_hook(0x00732E00, k732e0, 7, (void *)diag732E00_hook, &g_732e0Tramp, "DIAG732E00");
    // B2c-126g: all B2c-126 diagnostics enabled with verified instruction-boundary patch lengths.
    static const BYTE k72a47[7] = {0x8B, 0x81, 0x94, 0x02, 0x00, 0x00, 0x50};
    install_one_hook(0x0072A470, k72a47, 7, (void *)diag72A470_hook, &g_72a47Tramp, "DIAG72A470");
    static const BYTE k72a45[8] = {0x8B, 0x44, 0x24, 0x08, 0x8B, 0x54, 0x24, 0x04};
    install_one_hook(0x0072A450, k72a45, 8, (void *)diag72A450_hook, &g_72a45Tramp, "DIAG72A450");
    static const BYTE k72a43[10] = {0x8B, 0x44, 0x24, 0x04, 0x8B, 0x91, 0x94, 0x02, 0x00, 0x00};
    install_one_hook(0x0072A430, k72a43, 10, (void *)diag72A430_hook, &g_72a43Tramp, "DIAG72A430");
    static const BYTE k745a5[7] = {0x56, 0x8B, 0xF1, 0x57, 0x8B, 0x7E, 0x54};
    install_one_hook(0x00745A50, k745a5, 7, (void *)diag745A50_hook, &g_745a5Tramp, "DIAG745A50");
    static const BYTE k745a1[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xAC, 0x00, 0x00, 0x00};
    install_one_hook(0x00745A10, k745a1, 9, (void *)diag745A10_hook, &g_745a1Tramp, "DIAG745A10");
    static const BYTE k74598[7] = {0x56, 0x8B, 0xF1, 0x57, 0x8B, 0x7E, 0x54};
    install_one_hook(0x00745980, k74598, 7, (void *)diag745980_hook, &g_74598Tramp, "DIAG745980");
    static const BYTE k745b5[7] = {0x6A, 0xFF, 0x68, 0xB8, 0x0D, 0x06, 0x01};
    install_one_hook(0x00745B50, k745b5, 7, (void *)diag745B50_hook, &g_745b5Tramp, "DIAG745B50");
    static const BYTE k7458a[7] = {0x6A, 0xFF, 0x68, 0x20, 0x7A, 0x06, 0x01};
    install_one_hook(0x007458A0, k7458a, 7, (void *)diag7458A0_hook, &g_7458aTramp, "DIAG7458A0");
    static const BYTE k72e9d[7] = {0x6A, 0xFF, 0x68, 0xEB, 0x58, 0x06, 0x01};
    install_one_hook(0x0072E9D0, k72e9d, 7, (void *)diag72E9D0_hook, &g_72e9dTramp, "DIAG72E9D0");
    static const BYTE k71fee[10] = {0x56, 0x8B, 0xF1, 0x8B, 0x06, 0x8B, 0x50, 0x74, 0xFF, 0xD2};
    install_one_hook(0x0071FEE0, k71fee, 10, (void *)diag71FEE0_hook, &g_71feeTramp, "DIAG71FEE0");
    static const BYTE k71e93[5] = {0x8B, 0x01, 0xFF, 0x60, 0x28};
    install_one_hook(0x0071E930, k71e93, 5, (void *)diag71E930_hook, &g_71e93Tramp, "DIAG71E930");
    static const BYTE k71e91[5] = {0x8B, 0x01, 0xFF, 0x60, 0x24};
    install_one_hook(0x0071E910, k71e91, 5, (void *)diag71E910_hook, &g_71e91Tramp, "DIAG71E910");
    static const BYTE k71e9b[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0x88, 0x00, 0x00, 0x00};
    install_one_hook(0x0071E9B0, k71e9b, 9, (void *)diag71E9B0_hook, &g_71e9bTramp, "DIAG71E9B0");
    static const BYTE k71ea3[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0x88, 0x00, 0x00, 0x00};
    install_one_hook(0x0071EA30, k71ea3, 9, (void *)diag71EA30_hook, &g_71ea3Tramp, "DIAG71EA30");
    static const BYTE k72cd0[8] = {0x8B, 0x41, 0x14, 0x8B, 0x10, 0x8B, 0x42, 0x08};
    install_one_hook(0x0072CD00, k72cd0, 8, (void *)diag72CD00_hook, &g_72cd0Tramp, "DIAG72CD00");
    static const BYTE k72051[10] = {0x56, 0x8B, 0xF1, 0x8B, 0x06, 0x8B, 0x50, 0x60, 0xFF, 0xD2};
    install_one_hook(0x00720510, k72051, 10, (void *)diag720510_hook, &g_72051Tramp, "DIAG720510");
    static const BYTE k72027[7] = {0x6A, 0xFF, 0x68, 0x8B, 0x40, 0x06, 0x01};
    install_one_hook(0x00720270, k72027, 7, (void *)diag720270_hook, &g_72027Tramp, "DIAG720270");
    // B2c-124: 75xxxx session tick diagnostics.
    static const BYTE k750ec[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x8E, 0xA8, 0x00, 0x00, 0x00};
    install_one_hook(0x00750EC0, k750ec, 9, (void *)diag750EC0_hook, &g_750ecTramp, "DIAG750EC0");
    static const BYTE k72078[7] = {0x6A, 0xFF, 0x68, 0x22, 0x41, 0x06, 0x01};
    install_one_hook(0x00720780, k72078, 7, (void *)diag720780_hook, &g_72078Tramp, "DIAG720780");
    static const BYTE kdd2b[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DD2B90, kdd2b, 6, (void *)diagDD2B90_hook, &g_dd2bTramp, "DIAGDD2B90");
    static const BYTE kdcc49[6] = {0x8B, 0x41, 0x70, 0x83, 0xEC, 0x20};
    install_one_hook(0x00DCC490, kdcc49, 6, (void *)diagDCC490_hook, &g_dcc49Tramp, "DIAGDCC490");
    install_one_hook(0x00DCC4F0, kdcc49, 6, (void *)diagDCC4F0_hook, &g_dcc4fTramp, "DIAGDCC4F0");
    install_one_hook(0x00DCC250, kdd2b, 6, (void *)diagDCC250_hook, &g_dcc25Tramp, "DIAGDCC250");
    install_one_hook(0x0104ECE0, kdd2b, 6, (void *)diag104ECE0_hook, &g_104ecTramp, "DIAG104ECE0");
    static const BYTE k1002a[7] = {0x51, 0x53, 0x55, 0x8B, 0x6C, 0x24, 0x10};
    install_one_hook(0x01002A00, k1002a, 7, (void *)diag1002A00_hook, &g_1002aTramp, "DIAG1002A00");
    install_one_hook(0x00E19F50, kdd2b, 6, (void *)diagE19F50_hook, &g_e19fTramp, "DIAGE19F50");
    static const BYTE k1002b[6] = {0x83, 0xEC, 0x08, 0x53, 0x56, 0x57};
    install_one_hook(0x01002BA0, k1002b, 6, (void *)diag1002BA0_hook, &g_1002bTramp, "DIAG1002BA0");
    static const BYTE k1002b1[6] = {0x53, 0x55, 0x8B, 0x6C, 0x24, 0x0C};
    install_one_hook(0x01002B10, k1002b1, 6, (void *)diag1002B10_hook, &g_1002b1Tramp, "DIAG1002B10");
    static const BYTE k708b[7] = {0x6A, 0xFF, 0x68, 0xBC, 0x1C, 0x06, 0x01};
    install_one_hook(0x00708B00, k708b, 7, (void *)diag708B00_hook, &g_708bTramp, "DIAG708B00");
    static const BYTE k7042[7] = {0x6A, 0xFF, 0x68, 0x78, 0x52, 0x06, 0x01};
    install_one_hook(0x007042B0, k7042, 7, (void *)diag7042B0_hook, &g_7042Tramp, "DIAG7042B0");
    static const BYTE k726f[7] = {0x6A, 0xFF, 0x68, 0x78, 0x05, 0x05, 0x01};
    install_one_hook(0x00726F90, k726f, 7, (void *)diag726F90_hook, &g_726fTramp, "DIAG726F90");
    static const BYTE k7039[7] = {0x6A, 0xFF, 0x68, 0xAB, 0x18, 0x06, 0x01};
    install_one_hook(0x00703930, k7039, 7, (void *)diag703930_hook, &g_7039Tramp, "DIAG703930");
    // B2c-109: DIAG726E80 hook removed (guest pump-thread crash suspected).
    static const BYTE kdd4e3[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DD4E30, kdd4e3, 6, (void *)diagDD4E30_hook, &g_dd4e3Tramp, "DIAGDD4E30");
    static const BYTE k46fe[5] = {0x51, 0x8B, 0x44, 0x24, 0x08};
    install_one_hook(0x0046FED0, k46fe, 5, (void *)diag46FED0_hook, &g_46feTramp, "DIAG46FED0");
    static const BYTE kaf17[7] = {0x6A, 0x08, 0x68, 0xE0, 0x5C, 0x2D, 0x01};
    install_one_hook(0x00AF17BD, kaf17, 7, (void *)diag_af17bd_hook, &g_af17Tramp, "DIAGAF17BD");
    static const BYTE kaf126[7] = {0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x51, 0x51};
    install_one_hook(0x00AF126B, kaf126, 7, (void *)diag_af126b_hook, &g_af126Tramp, "DIAGAF126B");
    static const BYTE kb2721[7] = {0x83, 0xEC, 0x08, 0x53, 0x56, 0x8B, 0xF1};
    install_one_hook(0x00B27210, kb2721, 7, (void *)diagB27210_hook, &g_b27210Tramp, "DIAGB27210");
    // B2c-118: real ChrIns lookup/spawn instrumentation.
    static const BYTE kdc91[10] = {0x53, 0x8B, 0xCA, 0x56, 0x81, 0xE1, 0xFF, 0x00, 0x00, 0x00};
    install_one_hook(0x00DC9100, kdc91, 10, (void *)diagDC9100_hook, &g_dc91Tramp, "DIAGDC9100");
    static const BYTE kdcb48[8] = {0x53, 0x56, 0x57, 0x8B, 0xF0, 0x83, 0xCB, 0xFF};
    install_one_hook(0x00DCB480, kdcb48, 8, (void *)diagDCB480_hook, &g_dcb48Tramp, "DIAGDCB480");
    static const BYTE kdca21[7] = {0x6A, 0xFF, 0x68, 0x35, 0x97, 0x08, 0x01};
    install_one_hook(0x00DCA210, kdca21, 7, (void *)diagDCA210_hook, &g_dca21Tramp, "DIAGDCA210");
    static const BYTE kdcb4d[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DCB4D0, kdcb4d, 6, (void *)diagDCB4D0_hook, &g_dcb4dTramp, "DIAGDCB4D0");
    static const BYTE kdd231[6] = {0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF0};
    install_one_hook(0x00DD2310, kdd231, 6, (void *)diagDD2310_hook, &g_dd231Tramp, "DIAGDD2310");
    // B2c-127: natural session-connect tracing (read-only; lengths are clean instruction boundaries).
    static const BYTE k127_721540[7] = {0x6A, 0xFF, 0x68, 0xA0, 0x43, 0x06, 0x01};
    install_one_hook(0x00721540, k127_721540, 7, (void *)diag127_721540_hook, &g_i127_721540Tramp, "DIAG721540");
    static const BYTE k127_720e80[7] = {0x6A, 0xFF, 0x68, 0x7B, 0x42, 0x06, 0x01};
    install_one_hook(0x00720E80, k127_720e80, 7, (void *)diag127_720E80_hook, &g_i127_720E80Tramp, "DIAG720E80");
    static const BYTE k127_71ea80[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0x88, 0x00, 0x00, 0x00};
    install_one_hook(0x0071EA80, k127_71ea80, 9, (void *)diag127_71EA80_hook, &g_i127_71EA80Tramp, "DIAG71EA80");
    static const BYTE k127_72fd90[7] = {0x80, 0xB9, 0xED, 0x02, 0x00, 0x00, 0x00};
    install_one_hook(0x0072FD90, k127_72fd90, 7, (void *)diag127_72FD90_hook, &g_i127_72FD90Tramp, "DIAG72FD90");
    static const BYTE k127_72fc00[7] = {0x6A, 0xFF, 0x68, 0x88, 0x88, 0x06, 0x01};
    install_one_hook(0x0072FC00, k127_72fc00, 7, (void *)diag127_72FC00_hook, &g_i127_72FC00Tramp, "DIAG72FC00");
    static const BYTE k127_72f9a0[5] = {0x56, 0x8B, 0xF1, 0x8B, 0x06};
    install_one_hook(0x0072F9A0, k127_72f9a0, 5, (void *)diag127_72F9A0_hook, &g_i127_72F9A0Tramp, "DIAG72F9A0");
    static const BYTE k127_72f7f0[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xDC, 0x02, 0x00, 0x00};
    install_one_hook(0x0072F7F0, k127_72f7f0, 9, (void *)diag127_72F7F0_hook, &g_i127_72F7F0Tramp, "DIAG72F7F0");
    static const BYTE k127_72f5e0[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xF0, 0x02, 0x00, 0x00};
    install_one_hook(0x0072F5E0, k127_72f5e0, 9, (void *)diag127_72F5E0_hook, &g_i127_72F5E0Tramp, "DIAG72F5E0");
    static const BYTE k127_72efe0[7] = {0x6A, 0xFF, 0x68, 0x88, 0x59, 0x06, 0x01};
    install_one_hook(0x0072EFE0, k127_72efe0, 7, (void *)diag127_72EFE0_hook, &g_i127_72EFE0Tramp, "DIAG72EFE0");
    static const BYTE k127_72e1b0[9] = {0x56, 0x8B, 0xF1, 0x8D, 0x8E, 0x80, 0x01, 0x00, 0x00};
    install_one_hook(0x0072E1B0, k127_72e1b0, 9, (void *)diag127_72E1B0_hook, &g_i127_72E1B0Tramp, "DIAG72E1B0");
    static const BYTE k127_72daa0[8] = {0x83, 0xEC, 0x44, 0xA1, 0x04, 0x9E, 0x33, 0x01};
    install_one_hook(0x0072DAA0, k127_72daa0, 8, (void *)diag127_72DAA0_hook, &g_i127_72DAA0Tramp, "DIAG72DAA0");
    static const BYTE k127_72d2b0[7] = {0x6A, 0xFF, 0x68, 0x28, 0x56, 0x06, 0x01};
    install_one_hook(0x0072D2B0, k127_72d2b0, 7, (void *)diag127_72D2B0_hook, &g_i127_72D2B0Tramp, "DIAG72D2B0");
    static const BYTE k127_7201c0[7] = {0x6A, 0xFF, 0x68, 0xCB, 0x4C, 0x06, 0x01};
    install_one_hook(0x007201C0, k127_7201c0, 7, (void *)diag127_7201C0_hook, &g_i127_7201C0Tramp, "DIAG7201C0");
    static const BYTE k127_72de10[7] = {0x6A, 0xFF, 0x68, 0xEB, 0x57, 0x06, 0x01};
    install_one_hook(0x0072DE10, k127_72de10, 7, (void *)diag127_72DE10_hook, &g_i127_72DE10Tramp, "DIAG72DE10");
    static const BYTE k127_72cee0[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xF0, 0x02, 0x00, 0x00};
    install_one_hook(0x0072CEE0, k127_72cee0, 9, (void *)diag127_72CEE0_hook, &g_i127_72CEE0Tramp, "DIAG72CEE0");
    static const BYTE k127_72b3c0[7] = {0x6A, 0xFF, 0x68, 0xE8, 0x0D, 0x06, 0x01};
    install_one_hook(0x0072B3C0, k127_72b3c0, 7, (void *)diag127_72B3C0_hook, &g_i127_72B3C0Tramp, "DIAG72B3C0");
    static const BYTE k127_72db50[7] = {0x6A, 0xFF, 0x68, 0xA8, 0x57, 0x06, 0x01};
    install_one_hook(0x0072DB50, k127_72db50, 7, (void *)diag127_72DB50_hook, &g_i127_72DB50Tramp, "DIAG72DB50");
    static const BYTE k127_72d4b0[7] = {0x6A, 0xFF, 0x68, 0xDF, 0x56, 0x06, 0x01};
    install_one_hook(0x0072D4B0, k127_72d4b0, 7, (void *)diag127_72D4B0_hook, &g_i127_72D4B0Tramp, "DIAG72D4B0");
    static const BYTE k127_71e350[5] = {0x8B, 0x44, 0x24, 0x04, 0x56};
    install_one_hook(0x0071E350, k127_71e350, 5, (void *)diag127_71E350_hook, &g_i127_71E350Tramp, "DIAG71E350");
    static const BYTE k127_71ead0[7] = {0x6A, 0xFF, 0x68, 0x5B, 0x3D, 0x06, 0x01};
    install_one_hook(0x0071EAD0, k127_71ead0, 7, (void *)diag127_71EAD0_hook, &g_i127_71EAD0Tramp, "DIAG71EAD0");
    static const BYTE k127_71ebd0[7] = {0x6A, 0xFF, 0x68, 0x9B, 0x3D, 0x06, 0x01};
    install_one_hook(0x0071EBD0, k127_71ebd0, 7, (void *)diag127_71EBD0_hook, &g_i127_71EBD0Tramp, "DIAG71EBD0");
    static const BYTE k127_71ecb0[7] = {0x6A, 0xFF, 0x68, 0xDB, 0x3D, 0x06, 0x01};
    install_one_hook(0x0071ECB0, k127_71ecb0, 7, (void *)diag127_71ECB0_hook, &g_i127_71ECB0Tramp, "DIAG71ECB0");
    static const BYTE k127_7326e0[5] = {0x8B, 0x41, 0x14, 0x8B, 0x10};
    install_one_hook(0x007326E0, k127_7326e0, 5, (void *)diag127_7326E0_hook, &g_i127_7326E0Tramp, "DIAG7326E0");
    static const BYTE k127_72fe50[7] = {0x6A, 0xFF, 0x68, 0xA1, 0x5A, 0x06, 0x01};
    install_one_hook(0x0072FE50, k127_72fe50, 7, (void *)diag127_72FE50_hook, &g_i127_72FE50Tramp, "DIAG72FE50");
    static const BYTE k127_72ccd0[6] = {0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x14};
    install_one_hook(0x0072CCD0, k127_72ccd0, 6, (void *)diag127_72CCD0_hook, &g_i127_72CCD0Tramp, "DIAG72CCD0");
    static const BYTE k127_72d370[7] = {0x6A, 0xFF, 0x68, 0x28, 0x56, 0x06, 0x01};
    install_one_hook(0x0072D370, k127_72d370, 7, (void *)diag127_72D370_hook, &g_i127_72D370Tramp, "DIAG72D370");
    static const BYTE k127_72d3f0[6] = {0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x14};
    install_one_hook(0x0072D3F0, k127_72d3f0, 6, (void *)diag127_72D3F0_hook, &g_i127_72D3F0Tramp, "DIAG72D3F0");
    static const BYTE k127_744660[7] = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x00744660, k127_744660, 7, (void *)diag127_744660_hook, &g_i127_744660Tramp, "DIAG744660");
    // B2c-128: round-2 natural-connect tracing hooks (read-only; bytes verified vs DATA.exe by verify128.py).
    static const BYTE k128_71e970[9] = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0x88, 0x00, 0x00, 0x00};
    install_one_hook(0x0071E970, k128_71e970, 9, (void *)diag128_71E970_hook, &g_i128_71E970Tramp, "DIAG71E970");
    static const BYTE k128_72eef0[7] = {0x51, 0x53, 0x55, 0x56, 0x57, 0x8B, 0xF9};
    install_one_hook(0x0072EEF0, k128_72eef0, 7, (void *)diag128_72EEF0_hook, &g_i128_72EEF0Tramp, "DIAG72EEF0");
    static const BYTE k128_744b90[7] = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x00744B90, k128_744b90, 7, (void *)diag128_744B90_hook, &g_i128_744B90Tramp, "DIAG744B90");
    static const BYTE k128_744cf0[7] = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x00744CF0, k128_744cf0, 7, (void *)diag128_744CF0_hook, &g_i128_744CF0Tramp, "DIAG744CF0");
    static const BYTE k128_744dd0[7] = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x00744DD0, k128_744dd0, 7, (void *)diag128_744DD0_hook, &g_i128_744DD0Tramp, "DIAG744DD0");
    static const BYTE k128_745060[7] = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x00745060, k128_745060, 7, (void *)diag128_745060_hook, &g_i128_745060Tramp, "DIAG745060");
    // B2c-129: conn/leaf/6FE860/71F240/join-path diagnostics (read-only; bytes & boundaries verified vs DATA.exe by verify129.py).
    static const BYTE k129_745ab0[6]  = {0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x54};
    install_one_hook(0x00745AB0, k129_745ab0, 6,  (void *)diag129_745AB0_hook, &g_i129_745AB0Tramp, "DIAG745AB0");
    static const BYTE k129_7334a0[7]  = {0x56, 0x8B, 0xF1, 0x8B, 0x4E, 0x54, 0x57};
    install_one_hook(0x007334A0, k129_7334a0, 7,  (void *)diag129_7334A0_hook, &g_i129_7334A0Tramp, "DIAG7334A0");
    static const BYTE k129_7330b0[6]  = {0x56, 0x8B, 0xF1, 0x8D, 0x4E, 0x58};
    install_one_hook(0x007330B0, k129_7330b0, 6,  (void *)diag129_7330B0_hook, &g_i129_7330B0Tramp, "DIAG7330B0");
    static const BYTE k129_745670[7]  = {0x6A, 0xFF, 0x68, 0xE8, 0x79, 0x06, 0x01};
    install_one_hook(0x00745670, k129_745670, 7,  (void *)diag129_745670_hook, &g_i129_745670Tramp, "DIAG745670");
    static const BYTE k129_745700[7]  = {0x83, 0x89, 0xA8, 0x00, 0x00, 0x00, 0x02};
    install_one_hook(0x00745700, k129_745700, 7,  (void *)diag129_745700_hook, &g_i129_745700Tramp, "DIAG745700");
    static const BYTE k129_6fe860[7]  = {0x6A, 0xFF, 0x68, 0x48, 0x1B, 0x06, 0x01};
    install_one_hook(0x006FE860, k129_6fe860, 7,  (void *)diag129_6FE860_hook, &g_i129_6FE860Tramp, "DIAG6FE860");
    static const BYTE k129_71f240[6]  = {0x8B, 0x51, 0x5C, 0x8B, 0x49, 0x60};
    install_one_hook(0x0071F240, k129_71f240, 6,  (void *)diag129_71F240_hook, &g_i129_71F240Tramp, "DIAG71F240");
    static const BYTE k129_72e640[7]  = {0x6A, 0xFF, 0x68, 0xAB, 0x58, 0x06, 0x01};
    install_one_hook(0x0072E640, k129_72e640, 7,  (void *)diag129_72E640_hook, &g_i129_72E640Tramp, "DIAG72E640");
    static const BYTE k129_72e3d0[7]  = {0x51, 0x57, 0x8D, 0x44, 0x24, 0x04, 0x50};
    install_one_hook(0x0072E3D0, k129_72e3d0, 7,  (void *)diag129_72E3D0_hook, &g_i129_72E3D0Tramp, "DIAG72E3D0");
    static const BYTE k129_72eae0[9]  = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xE8, 0x02, 0x00, 0x00};
    install_one_hook(0x0072EAE0, k129_72eae0, 9,  (void *)diag129_72EAE0_hook, &g_i129_72EAE0Tramp, "DIAG72EAE0");
    static const BYTE k129_72f900[9]  = {0x56, 0x8B, 0xF1, 0x8B, 0x86, 0xF0, 0x02, 0x00, 0x00};
    install_one_hook(0x0072F900, k129_72f900, 9,  (void *)diag129_72F900_hook, &g_i129_72F900Tramp, "DIAG72F900");
    static const BYTE k129_72dcf0[6]  = {0x53, 0x8B, 0x5C, 0x24, 0x08, 0x56};
    install_one_hook(0x0072DCF0, k129_72dcf0, 6,  (void *)diag129_72DCF0_hook, &g_i129_72DCF0Tramp, "DIAG72DCF0");
    static const BYTE k129_72c940[8]  = {0x83, 0xEC, 0x44, 0xA1, 0x04, 0x9E, 0x33, 0x01};
    install_one_hook(0x0072C940, k129_72c940, 8,  (void *)diag129_72C940_hook, &g_i129_72C940Tramp, "DIAG72C940");
    static const BYTE k129_72c7c0[5]  = {0x53, 0x55, 0x56, 0x8B, 0xF1};
    install_one_hook(0x0072C7C0, k129_72c7c0, 5,  (void *)diag129_72C7C0_hook, &g_i129_72C7C0Tramp, "DIAG72C7C0");
    static const BYTE k129_72c2d0[7]  = {0x83, 0xEC, 0x0C, 0x8B, 0x44, 0x24, 0x10};
    install_one_hook(0x0072C2D0, k129_72c2d0, 7,  (void *)diag129_72C2D0_hook, &g_i129_72C2D0Tramp, "DIAG72C2D0");
    static const BYTE k129_72c3d0[10] = {0x57, 0x8B, 0xF9, 0x80, 0xBF, 0xED, 0x02, 0x00, 0x00, 0x00};
    install_one_hook(0x0072C3D0, k129_72c3d0, 10, (void *)diag129_72C3D0_hook, &g_i129_72C3D0Tramp, "DIAG72C3D0");
    static const BYTE k129_744ad0[7]  = {0x6A, 0xFF, 0x68, 0xD3, 0x78, 0x06, 0x01};
    install_one_hook(0x00744AD0, k129_744ad0, 7,  (void *)diag129_744AD0_hook, &g_i129_744AD0Tramp, "DIAG744AD0");
    static const BYTE k129_72df30[7]  = {0x51, 0x56, 0x8B, 0xF1, 0x8B, 0x46, 0x14};
    install_one_hook(0x0072DF30, k129_72df30, 7,  (void *)diag129_72DF30_hook, &g_i129_72DF30Tramp, "DIAG72DF30");
    static const BYTE k129_733130[6]  = {0x51, 0x53, 0x55, 0x56, 0x8B, 0xF1};
    install_one_hook(0x00733130, k129_733130, 6,  (void *)diag129_733130_hook, &g_i129_733130Tramp, "DIAG733130");
    static const BYTE k129_733050[7]  = {0x56, 0x8B, 0xF1, 0x8B, 0x4E, 0x54, 0x57};
    install_one_hook(0x00733050, k129_733050, 7,  (void *)diag129_733050_hook, &g_i129_733050Tramp, "DIAG733050");
    static const BYTE k129_732f90[5]  = {0x8B, 0x01, 0xFF, 0x60, 0x14};
    install_one_hook(0x00732F90, k129_732f90, 5,  (void *)diag129_732F90_hook, &g_i129_732F90Tramp, "DIAG732F90");
    static const BYTE k129_732f10[7]  = {0x80, 0xB9, 0x87, 0x00, 0x00, 0x00, 0x00};
    install_one_hook(0x00732F10, k129_732f10, 7,  (void *)diag129_732F10_hook, &g_i129_732F10Tramp, "DIAG732F10");
    static const BYTE k129_732f30[8]  = {0x53, 0x55, 0x56, 0x8B, 0xF1, 0x8B, 0x4E, 0x54};
    install_one_hook(0x00732F30, k129_732f30, 8,  (void *)diag129_732F30_hook, &g_i129_732F30Tramp, "DIAG732F30");
    static const BYTE k129_72f6c0[7]  = {0x6A, 0xFF, 0x68, 0x5C, 0x5A, 0x06, 0x01};
    install_one_hook(0x0072F6C0, k129_72f6c0, 7,  (void *)diag129_72F6C0_hook, &g_i129_72F6C0Tramp, "DIAG72F6C0");
    static const BYTE k129_72f4d0[7]  = {0x6A, 0xFF, 0x68, 0x03, 0x5F, 0x06, 0x01};
    install_one_hook(0x0072F4D0, k129_72f4d0, 7,  (void *)diag129_72F4D0_hook, &g_i129_72F4D0Tramp, "DIAG72F4D0");
    // B2c-130: 8 read-only diagnostic hooks.
    static const BYTE k130_745c20[6]  = {0x56, 0x8B, 0xF1, 0x8B, 0x4E, 0x54};
    install_one_hook(0x00745C20, k130_745c20, 6,  (void *)diag130_745C20_hook, &g_i130_745C20Tramp, "DIAG745C20");
    static const BYTE k130_72b250[7]  = {0x6A, 0xFF, 0x68, 0x56, 0x51, 0x06, 0x01};
    install_one_hook(0x0072B250, k130_72b250, 7,  (void *)diag130_72B250_hook, &g_i130_72B250Tramp, "DIAG72B250");
    static const BYTE k130_72b4b0[7]  = {0x6A, 0xFF, 0x68, 0xB0, 0x52, 0x06, 0x01};
    install_one_hook(0x0072B4B0, k130_72b4b0, 7,  (void *)diag130_72B4B0_hook, &g_i130_72B4B0Tramp, "DIAG72B4B0");
    static const BYTE k130_72ec60[7]  = {0x6A, 0xFF, 0x68, 0xD3, 0x55, 0x06, 0x01};
    install_one_hook(0x0072EC60, k130_72ec60, 7,  (void *)diag130_72EC60_hook, &g_i130_72EC60Tramp, "DIAG72EC60");
    static const BYTE k130_72ed10[7]  = {0x6A, 0xFF, 0x68, 0x58, 0x59, 0x06, 0x01};
    install_one_hook(0x0072ED10, k130_72ed10, 7,  (void *)diag130_72ED10_hook, &g_i130_72ED10Tramp, "DIAG72ED10");
    static const BYTE k130_731b60[6]  = {0x56, 0x8B, 0xF1, 0x8B, 0x4E, 0x34};
    install_one_hook(0x00731B60, k130_731b60, 6,  (void *)diag130_731B60_hook, &g_i130_731B60Tramp, "DIAG731B60");
    static const BYTE k130_719d70[7]  = {0x6A, 0xFF, 0x68, 0xF8, 0x36, 0x06, 0x01};
    install_one_hook(0x00719D70, k130_719d70, 7,  (void *)diag130_719D70_hook, &g_i130_719D70Tramp, "DIAG719D70");
    static const BYTE k130_72c460[7]  = {0x6A, 0xFF, 0x68, 0x3C, 0x55, 0x06, 0x01};
    install_one_hook(0x0072C460, k130_72c460, 7,  (void *)diag130_72C460_hook, &g_i130_72C460Tramp, "DIAG72C460");
}

static void ensure_init() {
    if (g_initState == 2) return;
    if (InterlockedCompareExchange(&g_initState, 1, 0) != 0) {
        while (g_initState != 2) Sleep(1);
        return;
    }
    peer_cs_ensure();
    WSADATA wsa;
    WSAStartup(0x0202, &wsa);
    parse_xlive_ini();
    parse_lite_ini();
    resolve_auto_port();
    resolve_auto_identity();
    {
        memset(g_entryGuid, 0, 64);
        size_t n = strlen(g_myName);
        if (n > 15) n = 15;
        memcpy(g_entryGuid, g_myName, n);
    }
    xlan_seed_initial_local_ip();
    {
        PeerSnapshot snap;
        peer_get_snapshot(&snap);
        char localStr[16], peerStr[16], listenStr[16];
        fmt_ip(snap.localLanIp, localStr);
        if (snap.peerIp.s_addr) fmt_ip(snap.peerIp, peerStr); else strcpy(peerStr, "auto");
        fmt_ip(g_listenIp, listenStr);
        logf("init: user=%s xuid=%llX online=%d slot=%d listenIP=%s localIP=%s listenPort=%u peerIP=%s peerPort=%u autoDiscover=%d room=%s wan=%d voice=%d fourP=%d nonce=%llX diagHooks=%d verboseLog=%d (B2c-145)",
             g_myName, g_myXuid, g_online, g_portSlot, listenStr, localStr, (unsigned)g_listenPort,
             peerStr, (unsigned)snap.peerPort, (int)g_autoDiscover, g_roomCode[0] ? g_roomCode : "(default)",
             (int)g_wanEnabled, (int)g_voiceEnabled, (int)g_coopFourPlayer, g_nonce, (int)g_diagHooks, (int)g_verboseLog);
        if (!g_autoDiscover && (g_myXuid == snap.peerXuid || (snap.peerName[0] && _stricmp(g_myName, snap.peerName) == 0))) {
            logf("WARN: duplicate local/peer identity (user=%s peer=%s xuid=%llX peerXuid=%llX) breaks sign detection! (B2c-139)",
                 g_myName, snap.peerName, g_myXuid, snap.peerXuid);
        }
    }
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        if (nt) g_captureBT = (pfnCaptureBT)GetProcAddress(nt, "RtlCaptureStackBackTrace");
        AddVectoredExceptionHandler(1, abort_veh);
        logf("VEH installed captureBT=%p", (void *)g_captureBT);
    }
    apply_mp_gate_patch();
    apply_coop_seamless_patches();  // B2c-135
    apply_spawn_gate_patches();  // B2c-41
    // B2c-63: sessconn VEH bp disabled (single-step re-arm poisoned host thread); exit-hook below replaces it.
    if (g_diagHooks) {
        install_ecad_hook();
        install_d9f150_hook();
        install_sos_hook();
    }
    install_guest_hooks();
    if (g_diagHooks) {
        install_diag_hooks();
    }
    install_qos_hooks();
    if (g_diagHooks) {
        install_b2b_hooks();
    }
    install_peer_hooks();
    if (g_online != 0) {
        if (g_autoDiscover && !g_discThread) {
            InterlockedExchange(&g_discStop, 0);
            g_discThread = CreateThread(NULL, 0, xlan_thread_proc, NULL, 0, NULL);
        }
        xlp_wan_start();
        char dir[MAX_PATH] = {0};
        dll_dir(dir, sizeof(dir));
        voice_start(dir, g_listenPort);
    } else {
        logf("OFFLINE mode active: XLAN/WAN/Voice skipped (B2c-142)");
    }
    InterlockedExchange(&g_initState, 2);
}

static void make_kid(XNKID *kid) {
    PeerSnapshot snap;
    peer_get_snapshot(&snap);
    memset(kid, 0, sizeof(*kid));
    kid->ab[0] = 0x80;  // XNET_XNKID_ONLINE_PEER
    for (int i = 1; i < 8; i++) {
        kid->ab[i] = (BYTE)((snap.nonce >> ((i - 1) * 8)) & 0xFF);
    }
}

static void fill_xnaddr_ex(XNADDR *out, IN_ADDR ip, WORD port, ULONGLONG xuid) {
    memset(out, 0, sizeof(*out));
    out->ina = ip;
    out->inaOnline = ip;
    out->wPortOnline = htons(port);
    // B2c-139: FNV-1a(port, xuid) only (no IP so abEnet stays invariant across NAT/VPN/localLanIp updates)
    ULONGLONG h = 14695981039346656037ULL;
    h ^= (BYTE)(port >> 8);   h *= 1099511628211ULL;
    h ^= (BYTE)(port & 0xFF); h *= 1099511628211ULL;
    for (int i = 0; i < 8; i++) { h ^= (BYTE)((xuid >> (i * 8)) & 0xFF); h *= 1099511628211ULL; }
    out->abEnet[0] = 0x02;
    out->abEnet[1] = (BYTE)(h & 0xFF);
    out->abEnet[2] = (BYTE)((h >> 8) & 0xFF);
    out->abEnet[3] = (BYTE)((h >> 16) & 0xFF);
    out->abEnet[4] = (BYTE)((h >> 24) & 0xFF);
    out->abEnet[5] = (BYTE)((h >> 32) & 0xFF);
    memcpy(out->abOnline, &xuid, 8);
    out->abOnline[8] = (BYTE)((port >> 8) & 0xFF);
    out->abOnline[9] = (BYTE)(port & 0xFF);
    out->abOnline[10] = 'X';
    out->abOnline[11] = 'L';
}

static void fill_xnaddr_local(XNADDR *out) {
    PeerSnapshot snap;
    peer_get_snapshot(&snap);
    IN_ADDR ip;
    if (g_listenIp.s_addr) ip = g_listenIp;
    else if (snap.localLanIp.s_addr) ip = snap.localLanIp;
    else ip.s_addr = htonl(INADDR_LOOPBACK);
    fill_xnaddr_ex(out, ip, g_listenPort, g_myXuid);
}

static void fill_xnaddr_peer(XNADDR *out) {
    PeerSnapshot snap;
    peer_get_snapshot(&snap);
    fill_xnaddr_ex(out, snap.peerIp, snap.peerPort, snap.peerXuid);
}

static void set_overlapped(PXOVERLAPPED p, ULONGLONG v) {
    if (p) {
        { static volatile LONG dn = 0; if (InterlockedIncrement(&dn) <= 200) { DWORD d[8] = {0}; __try { memcpy(d, p, sizeof(d)); } __except (EXCEPTION_EXECUTE_HANDLER) {} logf("OVERLAPPED-DUMP p=%p d0=%08X d1=%08X d2=%08X d3=%08X d4=%08X d5=%08X d6=%08X d7=%08X val=%llX (B2c-124)", (void *)p, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], v); } }
        *(ULONGLONG *)p = 0;  // B2c-125: InternalLow/High = success code 0 (game polls ==0; objptr there stalled f88 at 4)
        p->dwExtendedError = 0;
        if (p->hEvent) {  // B2c-123: signal completion event (game session state machine waits on it)
            static volatile LONG sn = 0;
            if (InterlockedIncrement(&sn) <= 30) logf("OVERLAPPED signal event=%p val=%llX (B2c-123)", (void *)p->hEvent, v);
            SetEvent(p->hEvent);
        }
    }
}

// ---------------------------------------------------------------- sockets
extern "C" {

__declspec(dllexport) int WINAPI XWSAStartup(WORD wVersionRequested, LPWSADATA lpWsaData) {
    trace_entry("XWSAStartup");
    ensure_init();
    return WSAStartup(wVersionRequested, lpWsaData);
}
__declspec(dllexport) int WINAPI XWSACleanup() {
    trace_entry("XWSACleanup"); return WSACleanup(); }
__declspec(dllexport) SOCKET WINAPI XCreateSocket(int af, int type, int protocol) {
    trace_entry("XCreateSocket");
    ensure_init();
    // v1.8: no pre-session gate. Reference trace (Online=1 boot) shows
    // the game legitimately creates+binds its QoS UDP sockets BEFORE
    // XSessionCreate; blocking them starves the session-setup chain.
    // (The v1.0 black-screen hang blamed on early sockets was actually
    // the rigid notification sequence, since fixed.)
    // B2a (transport audit M1/M2): the game transport expects XNet socket
    // semantics - datagram sockets are non-blocking (empty recvfrom must
    // return WSAEWOULDBLOCK, not block the tick). Blocking sockets wedged
    // the tick's recv-drain and triggered close-all (0xB2B0B0), killing both
    // boot transports ~20ms after bind. Protocol 254 (T3 secure datagram)
    // has no Winsock equivalent; map it to UDP.
    if (protocol == 254) protocol = IPPROTO_UDP;
    SOCKET s = socket(af, type, protocol);
    static unsigned long created = 0;
    if (++created <= 20) logf("XCreateSocket af=%d type=%d proto=%d -> %p", af, type, protocol, (void *)(uintptr_t)s);
    if (s != INVALID_SOCKET && type == SOCK_DGRAM) {
        u_long one = 1;
        ioctlsocket(s, FIONBIO, &one);
        disable_udp_connreset(s);  // B2c-139: prevent ICMP Port Unreachable WSAECONNRESET storm on LAN
    }
    return s;
}
static void sockmap_remove(SOCKET s);
static unsigned sockmap_port(SOCKET s);
__declspec(dllexport) int WINAPI XSocketClose(SOCKET s) {
    trace_entry("XSocketClose");
    unsigned closedRole = sockmap_port(s);
    DWORD retAddr = (DWORD)_ReturnAddress();
    { static volatile LONG n = 0; if (InterlockedIncrement(&n) <= 50) logf("XSocketClose sock=%u role=%u ret=%08X", (unsigned)s, closedRole, (unsigned)retAddr); }
    if (closedRole == 6004) {
        for (int i = 0; i < MAX_PEERS; i++) {
            InterlockedExchange((volatile LONG *)&g_rt[i].connectEntry, 0);
            InterlockedExchange(&g_rt[i].connectDone, 0);
        }
        InterlockedExchange((volatile LONG *)&g_connectEntry, 0);
        InterlockedExchange(&g_connectDone, 0);
        logf("SHUTDOWN-UNARM cleared managed connectEntry on XSocketClose role=%u ret=%08X (B2c-144)", closedRole, (unsigned)retAddr);
    }
    sockmap_remove(s);
    wan_sockq_remove(s);
    return closesocket(s); }
__declspec(dllexport) int WINAPI XSocketIOCTLSocket(SOCKET s, long cmd, u_long *argp) {
    trace_entry("XSocketIOCTLSocket");
    return ioctlsocket(s, cmd, argp);
}
__declspec(dllexport) int WINAPI XSocketSetSockOpt(SOCKET s, int level, int optname, const char *optval, int optlen) {
    trace_entry("XSocketSetSockOpt");
    { static volatile LONG n = 0; if (InterlockedIncrement(&n) <= 50) { DWORD v = 0; if (optval && optlen >= 4) memcpy(&v, optval, 4); logf("XSocketSetSockOpt sock=%u level=%d opt=%d len=%d val32=%08X", (unsigned)s, level, optname, optlen, (unsigned)v); } }
    return setsockopt(s, level, optname, optval, optlen);
}
__declspec(dllexport) int WINAPI XSocketGetSockOpt(SOCKET s, int level, int optname, char *optval, int *optlen) {
    trace_entry("XSocketGetSockOpt");
    return getsockopt(s, level, optname, optval, optlen);
}
static unsigned sess_port_unmap(unsigned actual);
__declspec(dllexport) int WINAPI XSocketGetSockName(SOCKET s, sockaddr *name, int *namelen) {
    trace_entry("XSocketGetSockName");
    int r = getsockname(s, name, namelen);
    if (r == 0 && name && namelen && *namelen >= (int)sizeof(sockaddr_in) && name->sa_family == AF_INET) {
        sockaddr_in *sin = (sockaddr_in *)name;
        unsigned actual = (unsigned)ntohs(sin->sin_port);
        unsigned unm = sess_port_unmap(actual);
        if (unm) sin->sin_port = htons((WORD)unm);
        static volatile LONG gn = 0;
        if (InterlockedIncrement(&gn) <= (g_verboseLog ? 40 : 5)) {
            logf("XSocketGetSockName sock=%u ip=%s actual=%u unmap=%u ret=%08X (B2c-130)",
                 (unsigned)s, inet_ntoa(sin->sin_addr), actual, unm, (unsigned)(DWORD)_ReturnAddress());
        }
    }
    return r;
}
// B2c-120/142: stride-4 collision-free mapping delegated to xlive_peers.h
static unsigned sess_port_map(unsigned req, unsigned off) {
    return xlp_sess_port_map(req, off);
}
static unsigned sess_port_unmap(unsigned actual) {
    return xlp_sess_port_unmap(actual);
}
// B2c-130: thread-safe 64-slot socket->boundPort table with cleanup and rebind update.
static CRITICAL_SECTION g_sockMapCS;
static volatile LONG g_sockMapInit = 0;
static SOCKET g_sockMapS[64] = {0};
static unsigned g_sockMapP[64] = {0};
static void sockmap_lock() {
    if (g_sockMapInit != 2) {
        if (InterlockedCompareExchange(&g_sockMapInit, 1, 0) == 0) {
            InitializeCriticalSection(&g_sockMapCS);
            InterlockedExchange(&g_sockMapInit, 2);
        } else {
            while (g_sockMapInit != 2) Sleep(0);
        }
    }
    EnterCriticalSection(&g_sockMapCS);
}
static void sockmap_unlock() { LeaveCriticalSection(&g_sockMapCS); }
static void sockmap_record(SOCKET s, unsigned bp) {
    if (!bp) return;
    sockmap_lock();
    int empty = -1;
    for (int i = 0; i < 64; i++) {
        if (g_sockMapP[i] && g_sockMapS[i] == s) { g_sockMapP[i] = bp; sockmap_unlock(); return; }
        if (empty < 0 && g_sockMapP[i] == 0) empty = i;
    }
    if (empty >= 0) { g_sockMapS[empty] = s; g_sockMapP[empty] = bp; }
    sockmap_unlock();
}
static void sockmap_remove(SOCKET s) {
    sockmap_lock();
    for (int i = 0; i < 64; i++) {
        if (g_sockMapP[i] && g_sockMapS[i] == s) { g_sockMapS[i] = 0; g_sockMapP[i] = 0; }
    }
    sockmap_unlock();
}
static unsigned sockmap_port(SOCKET s) {
    sockmap_lock();
    unsigned bp = 0;
    for (int i = 0; i < 64; i++) {
        if (g_sockMapP[i] && g_sockMapS[i] == s) { bp = g_sockMapP[i]; break; }
    }
    sockmap_unlock();
    return bp;
}
__declspec(dllexport) SOCKET WINAPI XSocketBind(SOCKET s, const sockaddr *name, int namelen) {
    trace_entry("XSocketBind");
    // B2c fix: game transports bind fixed ports 10011/6004. On one machine
    // the second instance's binds fail EADDRINUSE despite SO_REUSEADDR once
    // the first instance's sockets survive. Rewrite to per-instance config
    // ports: 10011 -> ListenPort, 6004 -> ListenPort+2 (peer dest = its
    // ListenPort+2, used by drain/Connect below; +2 avoids cross-instance
    // collision with the peer's ListenPort bind).
    unsigned reqPort = 0, replPort = 0;
    sockaddr_in tmpBind;
    const sockaddr *bindName = name;
    if (name && namelen >= (int)sizeof(sockaddr_in) && name->sa_family == AF_INET) {
        const sockaddr_in *sin0 = (const sockaddr_in *)name;
        reqPort = (unsigned)ntohs(sin0->sin_port);
        if (reqPort == 10011) replPort = (unsigned)g_listenPort;
        else if (reqPort == 6004) replPort = (unsigned)g_listenPort + 4;
        else { unsigned off = xlp_slot_from_port(g_listenPort); unsigned mp = sess_port_map(reqPort, off); if (mp) replPort = mp; }  // B2c-120/130/139/142
        bool needRewrite = (replPort && replPort != reqPort) || (g_listenIp.s_addr != 0 && sin0->sin_addr.s_addr == 0);
        if (needRewrite) {
            tmpBind = *sin0;
            if (replPort && replPort != reqPort) tmpBind.sin_port = htons((WORD)replPort);
            if (g_listenIp.s_addr != 0 && sin0->sin_addr.s_addr == 0) tmpBind.sin_addr = g_listenIp;
            bindName = (const sockaddr *)&tmpBind;
        }
    }
    int r = bind(s, bindName, namelen);
    if (r == 0) {
        sockmap_record(s, reqPort);
        if (reqPort) wan_sockq_bind(s, reqPort);
    }
    else logf("XSocketBind FAIL sock=%u req=%u wsaerr=%d (B2c-119)", (unsigned)s, reqPort, WSAGetLastError());
    { static volatile LONG n = 0; if (InterlockedIncrement(&n) <= 50) { if (name && namelen >= (int)sizeof(sockaddr_in)) { const sockaddr_in *sin = (const sockaddr_in *)name; logf("XSocketBind sock=%u -> %s:%u fam=%d r=%d req=%u repl=%u", (unsigned)s, inet_ntoa(sin->sin_addr), (unsigned)ntohs(sin->sin_port), (int)name->sa_family, r, reqPort, replPort); } else logf("XSocketBind sock=%u namelen=%d r=%d", (unsigned)s, namelen, r); } }
    if (r == 0) { static volatile LONG gn = 0; if (InterlockedIncrement(&gn) <= 50) { sockaddr_in actual; int alen = sizeof(actual); if (getsockname(s, (sockaddr *)&actual, &alen) == 0) logf("XSocketBind actual sock=%u -> %s:%u fam=%d", (unsigned)s, inet_ntoa(actual.sin_addr), (unsigned)ntohs(actual.sin_port), (int)actual.sin_family); } }
    return (SOCKET)r;
}
__declspec(dllexport) int WINAPI XSocketRecvFrom(SOCKET s, char *buf, int len, int flags, sockaddr *from, int *fromlen) {
    trace_entry("XSocketRecvFrom");
    int wr = wan_sockq_pop(s, buf, len, from, fromlen);
    if (wr > 0) {
        ++g_recvCount;
        return wr;
    }
    int r = recvfrom(s, buf, len, flags, from, fromlen);
    if (r > 0) {
        unsigned rawPort = 0, unmPort = 0;
        if (from && fromlen && *fromlen >= (int)sizeof(sockaddr_in) && from->sa_family == AF_INET) {
            sockaddr_in *sin = (sockaddr_in *)from;
            rawPort = (unsigned)ntohs(sin->sin_port);
            if (sin->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
                int sslot = xlp_sender_slot_from_port(rawPort);
                if (sslot >= 0 && sslot < 4) sin->sin_addr.s_addr = htonl(0x7F000001u + (DWORD)sslot);
            }
            unmPort = sess_port_unmap(rawPort);
            if (unmPort) sin->sin_port = htons((WORD)unmPort);
            else if (rawPort >= 3078 && rawPort <= 3081) sin->sin_port = htons(6004);
            else if (rawPort >= 3074 && rawPort <= 3077) sin->sin_port = htons(10011);
        }
        { unsigned roleR = sockmap_port(s); if (roleR) { static volatile LONG rn = 0; if (InterlockedIncrement(&rn) <= (g_verboseLog ? 400 : 5)) { DWORD fdw = 0; if (buf && r >= 4) { __try { memcpy(&fdw, buf, 4); } __except (EXCEPTION_EXECUTE_HANDLER) {} } logf("SESS-RECV sock=%u role=%u len=%d fromPort=%u(unmap=%u) first=%08X (B2c-130)", (unsigned)s, roleR, r, rawPort, unmPort, fdw); } } }

        unsigned long pc = ++g_recvCount;
        if (g_verboseLog && (pc % 1000 == 0)) logf("recvfrom packets=%lu last=%d bytes", pc, r);
        static volatile LONG okn = 0;
        if (InterlockedIncrement(&okn) <= (g_verboseLog ? 100 : 5)) {
            DWORD fdw = 0;
            if (buf && len >= 4) { __try { fdw = *(DWORD *)buf; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
            if (from && fromlen && *fromlen >= (int)sizeof(sockaddr_in)) {
                const sockaddr_in *sin = (const sockaddr_in *)from;
                logf("XSocketRecvFrom ok sock=%u len=%d from=%s:%u first=%08X", (unsigned)s, r, inet_ntoa(sin->sin_addr), (unsigned)ntohs(sin->sin_port), (unsigned)fdw);
            } else logf("XSocketRecvFrom ok sock=%u len=%d fromlen=%d first=%08X", (unsigned)s, r, fromlen ? *fromlen : 0, (unsigned)fdw);
        }
    }
    // B2b-2: capture + restore last error around logging - the game reads
    // WSAGetLastError right after us; logf I/O would corrupt 10035 into a
    // generic error and send the drain loop down its close-all path.
    else if (r < 0) { int e = WSAGetLastError(); static volatile LONG en = 0; if (InterlockedIncrement(&en) <= 50) logf("XSocketRecvFrom err sock=%u r=%d wsa=%d", (unsigned)s, r, e); WSASetLastError(e); }
    return r;
}
__declspec(dllexport) int WINAPI XSocketSendTo(SOCKET s, const char *buf, int len, int flags, sockaddr *to, int tolen) {
    trace_entry("XSocketSendTo", 100000);
    if (to && tolen >= (int)sizeof(sockaddr_in)) to->sa_family = AF_INET;
    // B2c-119/142: multi-peer WAN mux & stride-4 LAN virtual IP routing
    sockaddr_in tmpTo;
    const sockaddr *sendTo = to;
    unsigned replPort = 0;
    if (to && tolen >= (int)sizeof(sockaddr_in) && to->sa_family == AF_INET) {
        const sockaddr_in *sin = (const sockaddr_in *)to;
        unsigned destPort = (unsigned)ntohs(sin->sin_port);
        unsigned role = sockmap_port(s);
        PeerTableSnapshot ts;
        peer_get_table_snapshot(&ts);
        int matchIdx = -1;
        for (int i = 0; i < MAX_PEERS; i++) {
            if (!ts.peers[i].active) continue;
            if (ts.peers[i].virtualIna.s_addr == sin->sin_addr.s_addr ||
                ts.peers[i].ip.s_addr == sin->sin_addr.s_addr) { matchIdx = i; break; }
        }
        if (matchIdx < 0 && ts.activeCount > 0) {
            for (int i = 0; i < MAX_PEERS; i++) {
                if (ts.peers[i].active && ts.peers[i].wanLanIp.s_addr && ts.peers[i].wanLanIp.s_addr == sin->sin_addr.s_addr) {
                    matchIdx = i; break;
                }
            }
        }
        if (matchIdx >= 0 && ts.peers[matchIdx].wanAddr.sin_addr.s_addr != 0 &&
            (ts.peers[matchIdx].route == ROUTE_WAN ||
             (ts.peers[matchIdx].route == ROUTE_NONE && (ntohl(ts.peers[matchIdx].virtualIna.s_addr) >> 16) == 0x0AFA))) {
            unsigned dstChan = destPort;
            if (destPort >= 3074 && destPort <= 3077) dstChan = 10011;
            else if (destPort >= 3078 && destPort <= 3081) dstChan = 6004;
            else { unsigned u = sess_port_unmap(destPort); if (u) dstChan = u; }
            unsigned srcChan = role ? role : 10011;
            if (wan_send_mux_raw(ts.peers[matchIdx].wanAddr, (WORD)dstChan, (WORD)srcChan, buf, len)) {
                ++g_sendCount;
                return len;
            }
            return -1;
        }
        WORD targetPeerPort = (matchIdx >= 0 && ts.peers[matchIdx].port) ? ts.peers[matchIdx].port : (WORD)InterlockedCompareExchange(&g_peerPortAtomic, 0, 0);
        unsigned peerOff = xlp_slot_from_port(targetPeerPort);
        unsigned mp = sess_port_map(destPort, peerOff);
        if (mp) replPort = mp;
        else if (destPort == 10011 || (destPort >= 3074 && destPort <= 3077)) replPort = (unsigned)targetPeerPort;
        else if (destPort == 6004 || (destPort >= 3078 && destPort <= 3081)) replPort = (unsigned)targetPeerPort + 4;
        if (!replPort && role) {
            if (role == 10011) replPort = (unsigned)targetPeerPort;
            else if (role == 6004) replPort = (unsigned)targetPeerPort + 4;
            else { unsigned mr = sess_port_map(role, peerOff); if (mr) replPort = mr; }
        }
        IN_ADDR realIp = (matchIdx >= 0 && ts.peers[matchIdx].ip.s_addr) ? ts.peers[matchIdx].ip : sin->sin_addr;
        if (replPort || realIp.s_addr != sin->sin_addr.s_addr) {
            tmpTo = *sin;
            tmpTo.sin_addr = realIp;
            if (replPort) tmpTo.sin_port = htons((WORD)replPort);
            sendTo = (const sockaddr *)&tmpTo;
        }
    }
    // Diagnostic (v1.10): log destinations of the first 300 sends.
    static volatile LONG s_sendLog = 0;
    if (to && tolen >= (int)sizeof(sockaddr_in) && InterlockedIncrement(&s_sendLog) <= (g_verboseLog ? 300 : 5)) {
        const sockaddr_in *sin = (const sockaddr_in *)to;
        logf("XSocketSendTo sock=%u len=%d -> %s:%u fam=%d repl=%u (B2c-119)", (unsigned)s, len,
             inet_ntoa(sin->sin_addr), (unsigned)ntohs(sin->sin_port), (int)to->sa_family, replPort);
    }
    { unsigned roleS = sockmap_port(s); if (roleS) { static volatile LONG sn = 0; if (InterlockedIncrement(&sn) <= (g_verboseLog ? 400 : 5)) { DWORD fdw = 0; if (buf && len >= 4) { __try { memcpy(&fdw, buf, 4); } __except (EXCEPTION_EXECUTE_HANDLER) {} } unsigned dp = 0; if (to && tolen >= (int)sizeof(sockaddr_in)) dp = (unsigned)ntohs(((const sockaddr_in *)to)->sin_port); logf("SESS-SEND sock=%u role=%u len=%d dest=%u repl=%u first=%08X (B2c-121)", (unsigned)s, roleS, len, dp, replPort, fdw); } } }
    int r = sendto(s, buf, len, flags, sendTo, tolen);
    if (r > 0 && (++g_sendCount % 1000) == 0 && g_verboseLog) logf("sendto packets=%lu last=%d bytes", g_sendCount, r);
    return r;
}
__declspec(dllexport) int WINAPI XSocketWSAGetLastError() {
    // B2b-2: capture before trace_entry logging, which would corrupt it.
    int e = WSAGetLastError();
    trace_entry("XSocketWSAGetLastError"); return e; }
__declspec(dllexport) HANDLE WINAPI XSocketWSACreateEvent() {
    trace_entry("XSocketWSACreateEvent"); return WSACreateEvent(); }
__declspec(dllexport) BOOL WINAPI XSocketWSACloseEvent(HANDLE hEventObject) {
    trace_entry("XSocketWSACloseEvent"); return WSACloseEvent(hEventObject); }
__declspec(dllexport) DWORD WINAPI XSocketWSAWaitForMultipleEvents(DWORD cEvents, HANDLE *lphEvents, BOOL fWaitAll, DWORD dwTimeout, BOOL fAlertable) {
    trace_entry("XSocketWSAWaitForMultipleEvents");
    return WSAWaitForMultipleEvents(cEvents, lphEvents, fWaitAll, dwTimeout, fAlertable);
}
__declspec(dllexport) int WINAPI XSocketWSAEventSelect(SOCKET s, HANDLE hEventObject, long lNetworkEvents) {
    trace_entry("XSocketWSAEventSelect");
    wan_sockq_set_event(s, (WSAEVENT)hEventObject);
    return WSAEventSelect(s, hEventObject, lNetworkEvents);
}

// ---------------------------------------------------------------- XNet core
__declspec(dllexport) int WINAPI XLiveInitializeEx(void *pXii, DWORD dwVersion) {
    trace_entry("XLiveInitializeEx");
    (void)pXii; (void)dwVersion;
    ensure_init();
    logf("XLiveInitializeEx");
    return 0;
}
__declspec(dllexport) int WINAPI XLiveUninitialize() {
    trace_entry("XLiveUninitialize");
    xlp_wan_stop(true);
    voice_stop(true);
    InterlockedExchange(&g_discStop, 1);
    if (g_discThread) {
        WaitForSingleObject(g_discThread, 300);
        CloseHandle(g_discThread);
        g_discThread = NULL;
    }
    return 0;
}
__declspec(dllexport) int WINAPI XNetStartup(const void *pxnsp) {
    trace_entry("XNetStartup");
    (void)pxnsp;
    trace_entry("XNetStartup");
    ensure_init();
    return 0;
}
__declspec(dllexport) int WINAPI XNetCleanup() {
    trace_entry("XNetCleanup"); return 0; }
__declspec(dllexport) int WINAPI XOnlineStartup() { trace_entry("XOnlineStartup"); ensure_init(); return 0; }
__declspec(dllexport) int WINAPI XOnlineCleanup() {
    trace_entry("XOnlineCleanup"); return 0; }
__declspec(dllexport) DWORD WINAPI XNetGetEthernetLinkStatus() { trace_entry("XNetGetEthernetLinkStatus"); return 0x0000000B; }  // ACTIVE|100MBPS|FULL_DUPLEX (1|2|8)

__declspec(dllexport) int WINAPI XNetCreateKey(XNKID *pxnkid, XNKEY *pxnkey) {
    trace_entry("XNetCreateKey");
    ensure_init();
    PeerSnapshot snap;
    peer_get_snapshot(&snap);
    if (pxnkid) make_kid(pxnkid);
    if (pxnkey) *pxnkey = snap.key;
    return 0;
}
__declspec(dllexport) int WINAPI XNetRegisterKey(const XNKID *pxnkid, const XNKEY *pxnkey) {
    trace_entry("XNetRegisterKey");
    (void)pxnkid;
    if (pxnkey) {
        peer_cs_ensure();
        EnterCriticalSection(&g_peerCS);
        g_key = *pxnkey;
        LeaveCriticalSection(&g_peerCS);
    }
    return 0;
}
__declspec(dllexport) int WINAPI XNetUnregisterKey(const XNKID *pxnkid) {
    trace_entry("XNetUnregisterKey"); (void)pxnkid; return 0; }
__declspec(dllexport) int WINAPI XNetUnregisterInAddr(IN_ADDR ina) {
    trace_entry("XNetUnregisterInAddr"); (void)ina; return 0; }

__declspec(dllexport) int WINAPI XNetInAddrToXnAddr(IN_ADDR ina, XNADDR *pxna, XNKID *pxnkid) {
    trace_entry("XNetInAddrToXnAddr");
    ensure_init();
    if (!pxna) return ERROR_INVALID_PARAMETER;
    PeerTableSnapshot ts;
    peer_get_table_snapshot(&ts);
    IN_ADDR locIp;
    if (g_listenIp.s_addr) locIp = g_listenIp;
    else if (ts.localLanIp.s_addr) locIp = ts.localLanIp;
    else locIp.s_addr = htonl(INADDR_LOOPBACK);
    int matched = -1;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (!ts.peers[i].active) continue;
        if (ina.s_addr == ts.peers[i].virtualIna.s_addr || ina.s_addr == ts.peers[i].ip.s_addr) {
            matched = i; break;
        }
    }
    if (matched >= 0) {
        const PeerSlot &p = ts.peers[matched];
        IN_ADDR outIp = (p.route == ROUTE_WAN) ? p.virtualIna : (p.virtualIna.s_addr ? p.virtualIna : p.ip);
        fill_xnaddr_ex(pxna, outIp, p.port, p.xuid);
    } else if (ina.s_addr == locIp.s_addr || ina.s_addr == xlp_make_virt_loopback_ip(g_listenPort).s_addr) {
        fill_xnaddr_local(pxna);
    } else {
        fill_xnaddr_peer(pxna);
    }
    if (pxnkid) make_kid(pxnkid);
    { static volatile LONG n = 0; if (InterlockedIncrement(&n) <= (g_verboseLog ? 40 : 5)) { char inaS[16], peerS[16]; fmt_ip(ina, inaS); fmt_ip(pxna->inaOnline, peerS); logf("XNetInAddrToXnAddr ina=%s -> ip=%s:%u ret=%08X (B2c-142)", inaS, peerS, (unsigned)ntohs(pxna->wPortOnline), (unsigned)(DWORD)_ReturnAddress()); } }
    return 0;
}
__declspec(dllexport) int WINAPI XNetXnAddrToInAddr(const XNADDR *pxna, const XNKID *pxnkid, IN_ADDR *pina) {
    trace_entry("XNetXnAddrToInAddr");
    (void)pxnkid;
    ensure_init();
    if (!pxna || !pina) return ERROR_INVALID_PARAMETER;
    PeerTableSnapshot ts;
    peer_get_table_snapshot(&ts);
    XNADDR loc;
    fill_xnaddr_local(&loc);
    if (memcmp(pxna->abEnet, loc.abEnet, 6) == 0) {
        IN_ADDR locIp;
        if (g_listenIp.s_addr) locIp = g_listenIp;
        else if (ts.localLanIp.s_addr) locIp = ts.localLanIp;
        else locIp.s_addr = htonl(INADDR_LOOPBACK);
        *pina = locIp;
    } else {
        bool found = false;
        for (int i = 0; i < MAX_PEERS; i++) {
            if (!ts.peers[i].active) continue;
            const PeerSlot &p = ts.peers[i];
            IN_ADDR outIp = (p.route == ROUTE_WAN) ? p.virtualIna : (p.virtualIna.s_addr ? p.virtualIna : p.ip);
            XNADDR cand;
            fill_xnaddr_ex(&cand, outIp, p.port, p.xuid);
            if (memcmp(pxna->abEnet, cand.abEnet, 6) == 0 || memcmp(pxna->abOnline, cand.abOnline, 8) == 0) {
                *pina = outIp;
                found = true;
                break;
            }
        }
        if (!found) {
            if (pxna->inaOnline.s_addr) *pina = pxna->inaOnline;
            else if (pxna->ina.s_addr) *pina = pxna->ina;
            else if (ts.activeCount > 0) {
                for (int i = 0; i < MAX_PEERS; i++) {
                    if (ts.peers[i].active) { *pina = ts.peers[i].virtualIna.s_addr ? ts.peers[i].virtualIna : ts.peers[i].ip; break; }
                }
            } else {
                pina->s_addr = 0;
            }
        }
    }
    { static volatile LONG n = 0; if (InterlockedIncrement(&n) <= (g_verboseLog ? 40 : 5)) { char ipS[16]; fmt_ip(*pina, ipS); logf("XNetXnAddrToInAddr -> ip=%s port=%u ret=%08X (B2c-142)", ipS, (unsigned)ntohs(pxna->wPortOnline), (unsigned)(DWORD)_ReturnAddress()); } }
    return 0;
}
__declspec(dllexport) DWORD WINAPI XNetGetTitleXnAddr(XNADDR *pxna) {
    trace_entry("XNetGetTitleXnAddr");
    ensure_init();
    if (!pxna) return ERROR_INVALID_PARAMETER;
    fill_xnaddr_local(pxna);
    { static volatile LONG n = 0; if (InterlockedIncrement(&n) <= (g_verboseLog ? 20 : 5)) logf("XNetGetTitleXnAddr -> ip=%s port=%u enet=%02X%02X%02X%02X%02X%02X (B2c-130)", inet_ntoa(pxna->inaOnline), (unsigned)ntohs(pxna->wPortOnline), pxna->abEnet[0], pxna->abEnet[1], pxna->abEnet[2], pxna->abEnet[3], pxna->abEnet[4], pxna->abEnet[5]); }
    return 4;  // XNET_GET_XNADDR_STATIC (0 would mean PENDING: game polls forever)
}

// ---------------------------------------------------------------- QoS
__declspec(dllexport) int WINAPI XNetQosListen(const XNKID *pxnkid, const BYTE *pb, UINT cb, DWORD dwBitsPerSec, DWORD dwFlags) {
    trace_entry("XNetQosListen");
    (void)pxnkid; (void)pb; (void)cb; (void)dwBitsPerSec; (void)dwFlags;
    ensure_init();
    logf("XNetQosListen flags=%lu", (unsigned long)dwFlags);
    return 0;
}
static XNQOS *alloc_qos(UINT count) {
    size_t sz = sizeof(XNQOS) + (count > 0 ? (count - 1) * sizeof(XNQOSINFO) : 0);
    XNQOS *q = (XNQOS *)calloc(1, sz);
    if (!q) return NULL;
    q->cxnqos = count;
    q->cxnqosPending = 0;
    for (UINT i = 0; i < count; i++) {
        XNQOSINFO *info = &q->axnqosinfo[i];
        info->bFlags = 0x03;  // COMPLETE | TARGET_CONTACTED
        info->cProbesXmit = 1;
        info->cProbesRecv = 1;
        info->cbData = 0;
        info->pbData = NULL;
        info->wRttMinInMsecs = 1;
        info->wRttMedInMsecs = 1;
        info->dwUpBitsPerSec = 1000000;
        info->dwDnBitsPerSec = 1000000;
    }
    return q;
}
__declspec(dllexport) int WINAPI XNetQosLookup(UINT cxna, const XNADDR *apxna[], const XNKID *apxnkid[],
                                               const XNKEY *apxnkey[], UINT cina, const IN_ADDR aina[],
                                               const DWORD adwServiceId[], UINT cProbes, DWORD dwBitsPerSec,
                                               DWORD dwFlags, WSAEVENT hEvent, XNQOS **ppxnqos) {
    trace_entry("XNetQosLookup");
    (void)apxna; (void)apxnkid; (void)apxnkey; (void)aina; (void)adwServiceId;
    (void)cProbes; (void)dwBitsPerSec; (void)dwFlags; (void)hEvent;
    ensure_init();
    UINT count = cxna + cina;
    if (count == 0) count = 1;
    logf("XNetQosLookup cxna=%u cina=%u -> fabricated %u result(s)", cxna, cina, count);
    if (!ppxnqos) return ERROR_INVALID_PARAMETER;
    *ppxnqos = alloc_qos(count);
    if (hEvent && hEvent != INVALID_HANDLE_VALUE) WSASetEvent(hEvent);  // B2c-122
    return *ppxnqos ? 0 : ERROR_NOT_ENOUGH_MEMORY;
}
__declspec(dllexport) int WINAPI XNetQosServiceLookup(DWORD dwFlags, WSAEVENT hEvent, XNQOS **ppxnqos) {
    trace_entry("XNetQosServiceLookup");
    (void)dwFlags; (void)hEvent;
    ensure_init();
    logf("XNetQosServiceLookup");
    if (!ppxnqos) return ERROR_INVALID_PARAMETER;
    *ppxnqos = alloc_qos(1);
    if (*ppxnqos) {
        (*ppxnqos)->axnqosinfo[0].bFlags = 0x0B;  // COMPLETE|CONTACTED|DATA_RECEIVED
    }
    if (hEvent && hEvent != INVALID_HANDLE_VALUE) WSASetEvent(hEvent);  // B2c-122
    return *ppxnqos ? 0 : ERROR_NOT_ENOUGH_MEMORY;
}
__declspec(dllexport) int WINAPI XNetQosRelease(XNQOS *pxnqos) {
    trace_entry("XNetQosRelease");
    if (pxnqos) free(pxnqos);
    return 0;
}

// ---------------------------------------------------------------- sessions
struct SessionObj {
    DWORD magic;
    DWORD maxPublic;
    DWORD maxPrivate;
};
static const DWORD kSessionMagic = 0x53455353;  // 'SESS'

__declspec(dllexport) LONG WINAPI XSessionCreate(DWORD dwFlags, DWORD dwUserIndex, DWORD dwMaxPublicSlots,
                                                  DWORD dwMaxPrivateSlots, ULONGLONG *pqwSessionNonce,
                                                  PXSESSION_INFO pSessionInfo, PXOVERLAPPED pOverlapped,
                                                  HANDLE *phEnum) {
    trace_entry("XSessionCreate");
    ensure_init();
    PeerSnapshot snap;
    peer_get_snapshot(&snap);
    logf("XSessionCreate flags=%lX user=%lu maxPub=%lu maxPriv=%lu nonceIn=%llX",
         (unsigned long)dwFlags, dwUserIndex, dwMaxPublicSlots, dwMaxPrivateSlots,
         pqwSessionNonce ? *pqwSessionNonce : 0);
    if (pqwSessionNonce) *pqwSessionNonce = snap.nonce;
    SessionObj *obj = (SessionObj *)calloc(1, sizeof(SessionObj));
    obj->magic = kSessionMagic;
    obj->maxPublic = dwMaxPublicSlots;
    obj->maxPrivate = dwMaxPrivateSlots;
    g_sessionObj = obj;
    if (pSessionInfo) {
        bool kidZero = true;
        for (int i = 0; i < 8; i++) if (pSessionInfo->sessionID.ab[i] != 0) { kidZero = false; break; }
        if ((dwFlags & 1) != 0 || kidZero) {
            memset(pSessionInfo, 0, sizeof(XSESSION_INFO));
            make_kid(&pSessionInfo->sessionID);
            fill_xnaddr_local(&pSessionInfo->hostAddress);
            pSessionInfo->keyExchangeKey = snap.key;
            logf("XSessionCreate filled local pSessionInfo flags=%lX kidZero=%d port=%u enet=%02X%02X%02X%02X%02X%02X (B2c-130)",
                 (unsigned long)dwFlags, (int)kidZero, (unsigned)ntohs(pSessionInfo->hostAddress.wPortOnline),
                 pSessionInfo->hostAddress.abEnet[0], pSessionInfo->hostAddress.abEnet[1], pSessionInfo->hostAddress.abEnet[2],
                 pSessionInfo->hostAddress.abEnet[3], pSessionInfo->hostAddress.abEnet[4], pSessionInfo->hostAddress.abEnet[5]);
        } else {
            logf("XSessionCreate preserved host pSessionInfo flags=%lX ip=%s port=%u enet=%02X%02X%02X%02X%02X%02X (B2c-130)",
                 (unsigned long)dwFlags, inet_ntoa(pSessionInfo->hostAddress.inaOnline),
                 (unsigned)ntohs(pSessionInfo->hostAddress.wPortOnline),
                 pSessionInfo->hostAddress.abEnet[0], pSessionInfo->hostAddress.abEnet[1], pSessionInfo->hostAddress.abEnet[2],
                 pSessionInfo->hostAddress.abEnet[3], pSessionInfo->hostAddress.abEnet[4], pSessionInfo->hostAddress.abEnet[5]);
        }
    }
    set_overlapped(pOverlapped, (ULONGLONG)(uintptr_t)obj);
    if (phEnum) *phEnum = (HANDLE)obj;
    g_sessionCreated = true;
    g_sessionStarted = false;
    // v1.14 diagnostic/cure: mirror the game-side session init's
    // NetMan flags. F11955 sets B4E=1 ("session active") only via the
    // F11850 channel setup that a fabricated session never triggers;
    // without B4E the F27170 tick (and sign send downstream) never
    // runs. Write B4D (is-online) and B4E here, logging before/after.
    {
        BYTE *netman = *(BYTE **)0x13DAAD0;
        if (netman) {
            __try {
                logf("NetMan at Create: B4C=%d B4D=%d B4E=%d B4F=%d B60=%d",
                     netman[0xB4C], netman[0xB4D], netman[0xB4E], netman[0xB4F], netman[0xB60]);
                netman[0xB4D] = 1;
                netman[0xB4E] = 1;
                logf("NetMan after write: B4D=%d B4E=%d", netman[0xB4D], netman[0xB4E]);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                logf("NetMan write faulted");
            }
        } else {
            logf("NetMan null at Create");
        }
    }
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionJoinLocal(HANDLE hSession, DWORD dwUserCount,
                                                     const DWORD *pdwUserIndexes, const BOOL *pfPrivateSlots,
                                                     PXOVERLAPPED pOverlapped) {
    trace_entry("XSessionJoinLocal");
    (void)hSession; (void)dwUserCount; (void)pdwUserIndexes; (void)pfPrivateSlots;
    ensure_init();
    logf("XSessionJoinLocal count=%lu", dwUserCount);
    set_overlapped(pOverlapped, (ULONGLONG)(uintptr_t)hSession);
    return 0;
}
__declspec(dllexport) int WINAPI XSessionStart(HANDLE hSession, DWORD dwFlags, PXOVERLAPPED pOverlapped) {
    trace_entry("XSessionStart");
    (void)dwFlags;
    ensure_init();
    logf("XSessionStart handle=%p", hSession);
    set_overlapped(pOverlapped, (ULONGLONG)(uintptr_t)hSession);
    g_sessionStarted = true;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionJoinRemote(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5) {
    trace_entry("XSessionJoinRemote", 100000);
    ensure_init();
    logf("XSessionJoinRemote args=%lX %lX %lX %lX %lX", a1, a2, a3, a4, a5);
    if (a5) set_overlapped((PXOVERLAPPED)a5, (ULONGLONG)(uintptr_t)g_sessionObj);
    InterlockedIncrement(&g_joinedRemoteCount);
    return 0;
}
struct Prop18 {
    DWORD id;
    DWORD _04;
    BYTE type;
    BYTE _09[7];
    DWORD value;
    DWORD hi;
};
static Prop18 g_props18[32];
static const DWORD g_props8[2][2] = {{0x800A, 1}, {0x800B, 0}};

__declspec(dllexport) DWORD WINAPI XSessionSearchEx(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5,
                                                     DWORD a6, DWORD a7, DWORD a8, DWORD a9, DWORD a10,
                                                     DWORD a11) {
    trace_entry("XSessionSearchEx");
    ensure_init();
    // Two-phase semantics (derived from game disasm):
    //  phase 1 (a10==NULL): write needed bytes to *a9, return 0x7A.
    //  phase 2: fill container {count@+0, ptr}=a10 with 1 result (0x5C),
    //           return 0. a5 = criteria 0x18-prop count, a7 = criteria ptr,
    //           a1 = value of search key 0x80000008.
    static volatile LONG s_searchLog = 0;
    bool doLog = g_verboseLog || (InterlockedIncrement(&s_searchLog) <= 3);
    if (doLog) {
        logf("XSessionSearchEx args=%lX %lX %lX %lX %lX %lX %lX %lX %lX %lX %lX",
             a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
    }
    DWORD maxResults = (a3 > 0 && a3 < (DWORD)MAX_PEERS) ? a3 : (DWORD)MAX_PEERS;
    if (!a10) {
        if (a9) *(DWORD *)a9 = 8 + maxResults * 0x5C;
        return 0x7A;
    }
    PeerTableSnapshot ts;
    peer_get_table_snapshot(&ts);
    BYTE *cont = (BYTE *)a10;
    if (!g_online || (g_autoDiscover && ts.activeCount == 0)) {
        *(DWORD *)(cont + 0) = 0;
        *(void **)(cont + 4) = NULL;
        return 0;
    }
    DWORD nCrit = 0;
    ULONGLONG guestGuidLo = 2036427856ULL, guestGuidHi = 0;
    DWORD crit24 = 7;
    Prop18 critCopy[32];
    if (a7 && a5 && a5 <= 32) {
        const Prop18 *crit = (const Prop18 *)a7;
        nCrit = a5;
        for (DWORD i = 0; i < nCrit; i++) {
            critCopy[i] = crit[i];
            if (critCopy[i].id == 0x80000008) critCopy[i].value = a1;
            if (crit[i].id == 0x2000001D)
                guestGuidLo = (ULONGLONG)crit[i].value | ((ULONGLONG)crit[i].hi << 32);
            if (crit[i].id == 0x2000001E)
                guestGuidHi = (ULONGLONG)crit[i].value | ((ULONGLONG)crit[i].hi << 32);
            if (crit[i].id == 0x10000024) crit24 = crit[i].value;
            if (doLog) logf("  crit[%lu] id=%lX type=%u value=%lu", i, crit[i].id, crit[i].type, crit[i].value);
        }
    }
    static volatile LONG s_fabSlot = 0;
    static WCHAR peerNameWPool[8][MAX_PEERS][32];
    static Prop18 fabPool[8][MAX_PEERS][48];
    LONG slot = InterlockedIncrement(&s_fabSlot) & 7;
    BYTE *resBase = cont + 8;
    DWORD outCnt = 0;
    for (int pi = 0; pi < MAX_PEERS && outCnt < maxResults; pi++) {
        if (!ts.peers[pi].active) continue;
        const PeerSlot &p = ts.peers[pi];
        IN_ADDR outIp = (p.route == ROUTE_WAN) ? p.virtualIna : (p.virtualIna.s_addr ? p.virtualIna : p.ip);
        XSESSION_SEARCHRESULT *r = (XSESSION_SEARCHRESULT *)(resBase + outCnt * 0x5C);
        memset(r, 0, 0x5C);
        make_kid(&r->info.sessionID);
        fill_xnaddr_ex(&r->info.hostAddress, outIp, p.port, p.xuid);
        r->info.keyExchangeKey = ts.key;
        r->dwOpenPublicSlots = 4;
        r->dwOpenPrivateSlots = 0;
        r->dwFilledPublicSlots = (DWORD)(ts.activeCount > 3 ? 3 : ts.activeCount);
        r->dwFilledPrivateSlots = 0;

        WCHAR *peerNameW = peerNameWPool[slot][outCnt];
        char pnBuf[16];
        if (p.name[0]) { strncpy(pnBuf, p.name, 15); pnBuf[15] = 0; }
        else _snprintf_s(pnBuf, 16, _TRUNCATE, "Player%d", pi + 2);
        MultiByteToWideChar(CP_ACP, 0, pnBuf, -1, peerNameW, 32);

        Prop18 *fab = fabPool[slot][outCnt];
        DWORD nf = 0;
        auto addProp = [&](DWORD id, BYTE type, DWORD lo, DWORD hi) {
            if (nf >= 48) return;
            Prop18 &pr = fab[nf++];
            memset(&pr, 0, sizeof(pr));
            pr.id = id; pr.type = type; pr.value = lo; pr.hi = hi;
        };
        ULONGLONG HOST_LO = 0, HOST_HI = 0;
        BYTE gb[16] = {0};
        size_t nl = strlen(pnBuf); if (nl > 15) nl = 15;
        memcpy(gb, pnBuf, nl);
        memcpy(&HOST_LO, gb, 8);
        memcpy(&HOST_HI, gb + 8, 8);
        addProp(0x1000000C, 1, 44, 0);
        addProp(0x1000000D, 1, crit24, 0);
        addProp(0x10000010, 1, 1, 0);
        addProp(0x2000000E, 2, (DWORD)HOST_LO, (DWORD)(HOST_LO >> 32));
        addProp(0x2000000F, 2, (DWORD)HOST_HI, (DWORD)(HOST_HI >> 32));
        addProp(0x20000015, 2, (DWORD)guestGuidLo, (DWORD)(guestGuidLo >> 32));
        addProp(0x20000017, 2, (DWORD)guestGuidHi, (DWORD)(guestGuidHi >> 32));
        addProp(0x20000018, 2, (DWORD)guestGuidLo, (DWORD)(guestGuidLo >> 32));
        addProp(0x20000019, 2, (DWORD)guestGuidHi, (DWORD)(guestGuidHi >> 32));
        addProp(0x2000001A, 2, (DWORD)guestGuidLo, (DWORD)(guestGuidLo >> 32));
        addProp(0x2000001B, 2, (DWORD)guestGuidHi, (DWORD)(guestGuidHi >> 32));
        addProp(0x40008109, 4, (DWORD)(wcslen(peerNameW) * 2), (DWORD)peerNameW);
        for (DWORD i = 0; i < nCrit; i++) {
            bool dup = false;
            for (DWORD j = 0; j < nf; j++) if (fab[j].id == critCopy[i].id) dup = true;
            if (!dup && nf < 48) fab[nf++] = critCopy[i];
        }
        *(DWORD *)((BYTE *)r + 0x4C) = nf;
        *(DWORD *)((BYTE *)r + 0x50) = 2;
        *(void **)((BYTE *)r + 0x54) = fab;
        *(void **)((BYTE *)r + 0x58) = (void *)g_props8;
        outCnt++;
    }
    *(DWORD *)(cont + 0) = outCnt;
    *(void **)(cont + 4) = outCnt ? (void *)resBase : NULL;
    if (doLog) logf("SearchEx returned %lu active peer(s) (B2c-142)", outCnt);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionLeaveRemote(DWORD a1, DWORD a2, DWORD a3, DWORD a4) {
    trace_entry("XSessionLeaveRemote");
    (void)a1; (void)a2; (void)a3;
    if (a4) set_overlapped((PXOVERLAPPED)a4, 0);
    if (InterlockedDecrement(&g_joinedRemoteCount) < 0) InterlockedExchange(&g_joinedRemoteCount, 0);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionLeaveLocal(DWORD a1, DWORD a2, DWORD a3, DWORD a4) {
    trace_entry("XSessionLeaveLocal");
    (void)a1; (void)a2; (void)a3;
    if (a4) set_overlapped((PXOVERLAPPED)a4, 0);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionModify(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5) {
    trace_entry("XSessionModify", 100000);
    // Diagnostic dump (v1.10): sign advertisement should arrive here
    // or via XUserSetPropertyEx. Args are generic DWORDs; a3/a4 are
    // likely property/context pointers - dump them guarded by SEH.
    logf("XSessionModify args=%lX %lX %lX %lX %lX", a1, a2, a3, a4, a5);
    const DWORD cand[2] = {a4, a3};
    for (int ci = 0; ci < 2; ci++) {
        DWORD ptr = cand[ci];
        if (ptr < 0x10000 || ptr > 0x7FFF0000) continue;
        BYTE buf[64];
        bool ok = false;
        __try {
            memcpy(buf, (const void *)(ULONG_PTR)ptr, sizeof(buf));
            ok = true;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        if (ok) {
            char hex[200];
            hex[0] = 0;
            for (int i = 0; i < 64; i++) {
                char tmp[4];
                _snprintf(tmp, sizeof(tmp), "%02X", buf[i]);
                strcat(hex, tmp);
            }
            logf("  cand%d ptr=%08X mem=%s", ci, ptr, hex);
        }
    }
    if (a5) set_overlapped((PXOVERLAPPED)a5, 0);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionMigrateHost(DWORD a1, DWORD a2, DWORD a3, DWORD a4) {
    trace_entry("XSessionMigrateHost");
    (void)a1; (void)a2; (void)a3;
    if (a4) set_overlapped((PXOVERLAPPED)a4, 0);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionArbitrationRegister(DWORD a1, DWORD a2, DWORD a3, DWORD a4,
                                                                DWORD a5, DWORD a6, DWORD a7) {
    trace_entry("XSessionArbitrationRegister");
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (a7) set_overlapped((PXOVERLAPPED)a7, 0);
    return 0;
}
__declspec(dllexport) int WINAPI XSessionEnd(DWORD a1, DWORD a2) {
    trace_entry("XSessionEnd");
    (void)a1;
    if (a2) set_overlapped((PXOVERLAPPED)a2, 0);
    g_sessionStarted = false;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionDelete(DWORD a1, DWORD a2) {
    trace_entry("XSessionDelete");
    (void)a1;
    if (a2) set_overlapped((PXOVERLAPPED)a2, 0);
    g_sessionCreated = false;
    g_sessionStarted = false;
    InterlockedExchange(&g_joinedRemoteCount, 0);
    reset_summon_state();  // B2c-135
    return 0;
}
__declspec(dllexport) DWORD WINAPI XSessionWriteStats(DWORD a1, DWORD a2, DWORD a3, DWORD a4, DWORD a5,
                                                      PXOVERLAPPED pOverlapped) {
    trace_entry("XSessionWriteStats");
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    set_overlapped(pOverlapped, (ULONGLONG)(uintptr_t)g_sessionObj);
    return 0;
}
__declspec(dllexport) int WINAPI XEnumerate(HANDLE hEnum, CHAR *pvBuffer, DWORD cbBuffer,
                                            PDWORD pcItemsReturned, PXOVERLAPPED pOverlapped) {
    trace_entry("XEnumerate");
    (void)hEnum; (void)pvBuffer; (void)cbBuffer; (void)pOverlapped;
    if (pcItemsReturned) *pcItemsReturned = 0;
    return 0;
}

// ---------------------------------------------------------------- identity/profile
__declspec(dllexport) int WINAPI XUserGetXUID(DWORD dwUserIndex, PXUID pXuid) {
    trace_entry("XUserGetXUID");
    ensure_init();
    if (dwUserIndex != 0) return (int)0x80070002;
    if (pXuid) *pXuid = g_myXuid;
    return 0;
}
__declspec(dllexport) int WINAPI XUserGetName(DWORD dwUserIndex, LPSTR szUserName, DWORD cchUserName) {
    trace_entry("XUserGetName");
    ensure_init();
    if (dwUserIndex != 0) return (int)0x80070002;
    if (szUserName && cchUserName) {
        strncpy(szUserName, g_myName, cchUserName - 1);
        szUserName[cchUserName - 1] = 0;
    }
    return 0;
}
__declspec(dllexport) XUSER_SIGNIN_STATE WINAPI XUserGetSigninState(DWORD dwUserIndex) {
    trace_entry("XUserGetSigninState");
    ensure_init();
    if (dwUserIndex != 0) return eXUserSigninState_NotSignedIn;
    return g_online ? eXUserSigninState_SignedInToLive : eXUserSigninState_SignedInLocally;
}
__declspec(dllexport) int WINAPI XUserGetSigninInfo(DWORD dwUserIndex, DWORD dwFlags, PXUSER_SIGNIN_INFO pSigninInfo) {
    trace_entry("XUserGetSigninInfo");
    (void)dwFlags;
    trace_entry("XUserGetSigninInfo");
    ensure_init();
    if (dwUserIndex != 0) return (int)0x80070002;
    if (!pSigninInfo) return ERROR_INVALID_PARAMETER;
    memset(pSigninInfo, 0, sizeof(*pSigninInfo));
    pSigninInfo->xuid = g_myXuid;
    pSigninInfo->dwInfoFlags = g_online ? XUSER_INFO_FLAG_LIVE_ENABLED : 0;
    pSigninInfo->UserSigninState = g_online ? eXUserSigninState_SignedInToLive
                                            : eXUserSigninState_SignedInLocally;
    strncpy(pSigninInfo->szUserName, g_myName, sizeof(pSigninInfo->szUserName) - 1);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserCheckPrivilege(DWORD dwUserIndex, DWORD privilegeType, PBOOL pfResult) {
    trace_entry("XUserCheckPrivilege");
    (void)dwUserIndex; (void)privilegeType;
    trace_entry("XUserCheckPrivilege");
    if (pfResult) *pfResult = TRUE;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserSetContext(DWORD dwUserIndex, DWORD dwContextId, DWORD dwContextValue) {
    trace_entry("XUserSetContext");
    (void)dwUserIndex; (void)dwContextId; (void)dwContextValue;
    return 0;
}
__declspec(dllexport) int WINAPI XUserSetContextEx(DWORD dwUserIndex, DWORD dwContextId, DWORD dwContextValue,
                                                   PXOVERLAPPED pOverlapped) {
    trace_entry("XUserSetContextEx");
    (void)dwUserIndex; (void)dwContextId; (void)dwContextValue;
    set_overlapped(pOverlapped, 0);
    return 0;
}
__declspec(dllexport) int WINAPI XUserSetPropertyEx(DWORD dwUserIndex, DWORD dwPropertyId, DWORD cbValue,
                                                    void *pvValue, PXOVERLAPPED pOverlapped) {
    trace_entry("XUserSetPropertyEx", 100000);
    // Diagnostic dump (v1.10): log every property set with value bytes (VerboseLog=1 only).
    if (g_verboseLog) {
        static volatile LONG s_propLog = 0;
        if (InterlockedIncrement(&s_propLog) <= 1000000) {
            char hex[64];
            hex[0] = 0;
            int n = (int)cbValue < 16 ? (int)cbValue : 16;
            if (pvValue && n > 0) {
                BYTE buf[16];
                bool ok = false;
                __try {
                    memcpy(buf, pvValue, n);
                    ok = true;
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                }
                if (ok) {
                    for (int i = 0; i < n; i++) {
                        char tmp[4];
                        _snprintf(tmp, sizeof(tmp), "%02X", buf[i]);
                        strcat(hex, tmp);
                    }
                }
            }
            logf("XUserSetPropertyEx user=%lu prop=0x%lX cb=%lu val=%s", dwUserIndex,
                 (unsigned long)dwPropertyId, (unsigned long)cbValue, hex);
        }
    }
    set_overlapped(pOverlapped, 0);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserReadProfileSettings(DWORD dwTitleId, DWORD dwUserIndex,
                                                           DWORD dwNumSettingIds, DWORD *pdwSettingIds,
                                                           DWORD *pcbResults,
                                                           XUSER_READ_PROFILE_SETTING_RESULT *pResults,
                                                           PXOVERLAPPED pOverlapped) {
    trace_entry("XUserReadProfileSettings");
    (void)dwTitleId; (void)pOverlapped;
    ensure_init();
    if (!pcbResults) return ERROR_INVALID_PARAMETER;
    if (*pcbResults == 0) {
        DWORD size = sizeof(XUSER_READ_PROFILE_SETTING_RESULT);
        for (DWORD i = 0; i < dwNumSettingIds; i++) {
            size += ((pdwSettingIds[i] >> 16) & 0xFFF) + sizeof(XUSER_PROFILE_SETTING);
        }
        *pcbResults = size;
        logf("XUserReadProfileSettings probe: n=%lu needed=%lu", dwNumSettingIds, size);
        return ERROR_INSUFFICIENT_BUFFER;  // 0x7A, phase 1
    }
    if (!pResults) return ERROR_INSUFFICIENT_BUFFER;
    memset(pResults, 0, *pcbResults);
    pResults->dwSettingsLen = dwNumSettingIds;
    pResults->pSettings = (XUSER_PROFILE_SETTING *)((BYTE *)pResults + sizeof(XUSER_READ_PROFILE_SETTING_RESULT));
    for (DWORD i = 0; i < dwNumSettingIds; i++) {
        XUSER_PROFILE_SETTING *s = &pResults->pSettings[i];
        s->user.dwUserIndex = 0;
        s->dwSettingId = pdwSettingIds[i];
        if (pdwSettingIds[i] == 0x10040005) {
            // language setting: type 1, value 2 = English (our Arabic slot)
            s->source = XSOURCE_DEFAULT;
            s->data.type = 1;
            s->data.nData = 2;
        } else {
            s->source = XSOURCE_NO_VALUE;
            s->data.type = (BYTE)((pdwSettingIds[i] >> 28) & 0xF);
        }
    }
    logf("XUserReadProfileSettings fill: n=%lu", dwNumSettingIds);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserWriteProfileSettings(DWORD dwUserIndex, DWORD dwNumSettings,
                                                             const PXUSER_PROFILE_SETTING pSettings,
                                                             PXOVERLAPPED pOverlapped) {
    trace_entry("XUserWriteProfileSettings");
    (void)dwUserIndex; (void)pSettings; (void)pOverlapped;
    logf("XUserWriteProfileSettings n=%lu (discarded)", dwNumSettings);
    return 0;
}
__declspec(dllexport) int WINAPI XUserAreUsersFriends(DWORD dwUserIndex, DWORD *pXuids, DWORD dwXuidCount,
                                                      DWORD *pResult, PXOVERLAPPED pOverlapped) {
    trace_entry("XUserAreUsersFriends");
    (void)dwUserIndex; (void)pXuids; (void)pOverlapped;
    if (pResult) {
        for (DWORD i = 0; i < dwXuidCount; i++) pResult[i] = FALSE;
    }
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserWriteAchievements(DWORD count, PXUSER_ACHIEVEMENT pAchievement, LPVOID pOverlap) {
    trace_entry("XUserWriteAchievements");
    (void)count; (void)pAchievement; (void)pOverlap;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserCreateAchievementEnumerator(DWORD dwTitleId, DWORD dwUserIndex, XUID xuid,
                                                                    DWORD dwDetailFlags, DWORD dwStartingIndex,
                                                                    DWORD MaxEnumerator, PDWORD pchBuffer,
                                                                    PHANDLE phEnum) {
    trace_entry("XUserCreateAchievementEnumerator");
    (void)dwTitleId; (void)dwUserIndex; (void)xuid; (void)dwDetailFlags; (void)dwStartingIndex;
    if (pchBuffer) *pchBuffer = MaxEnumerator * sizeof(XACHIEVEMENT_DETAILS);
    if (phEnum) *phEnum = CreateMutexA(NULL, FALSE, NULL);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserReadStats(DWORD dwTitleId, DWORD dwNumXuids, CONST XUID *pXuids,
                                                  DWORD dwNumStatsSpecs, DWORD *pSpecs, DWORD *pcbResults,
                                                  DWORD *pResults, PXOVERLAPPED pOverlapped) {
    trace_entry("XUserReadStats");
    (void)dwTitleId; (void)dwNumXuids; (void)pXuids; (void)dwNumStatsSpecs; (void)pSpecs; (void)pOverlapped;
    if (pcbResults && *pcbResults == 0) {
        *pcbResults = 4;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (pResults) *pResults = 0;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XUserCreateStatsEnumeratorByRank(DWORD dwTitleId, DWORD dwRankStart,
                                                                    DWORD dwNumRows, DWORD dwNuStatSpec,
                                                                    void *pSpecs, DWORD *pcbBuffer, PHANDLE phEnum) {
    trace_entry("XUserCreateStatsEnumeratorByRank");
    (void)dwTitleId; (void)dwRankStart; (void)dwNumRows; (void)dwNuStatSpec; (void)pSpecs;
    if (pcbBuffer) *pcbBuffer = 0;
    if (phEnum) *phEnum = 0;
    return 1;
}
__declspec(dllexport) int WINAPI XUserMuteListQuery(DWORD a1, DWORD a2, DWORD a3, DWORD a4) {
    trace_entry("XUserMuteListQuery");
    (void)a1; (void)a2; (void)a3; (void)a4;
    return 0;
}
__declspec(dllexport) int WINAPI XInviteGetAcceptedInfo(DWORD a1, DWORD a2) {
    trace_entry("XInviteGetAcceptedInfo");
    (void)a1; (void)a2;
    return 1;
}

// ---------------------------------------------------------------- notify/overlapped/UI
// Notification delivery: the game polls XNotifyGetNext during boot and
// waits for the sign-in sequence (UI show/hide, SIGNINCHANGED, storage,
// profile, input devices, live connection/content/membership) before
// leaving the splash screen. Returning FALSE forever hangs the title
// (black screen).
//
// v1.6: per-listener area semantics (modelled on the reference
// implementation's observable behaviour). The game creates several
// listeners, each with an area mask (XNOTIFY_SYSTEM=1, XNOTIFY_LIVE=2,
// ...). A generic filter (0) is remapped per listener: a SYSTEM
// listener walks UI -> SIGNIN -> STORAGE -> PROFILE -> INPUTDEV ->
// INPUTCFG, a LIVE listener walks LIVECONN -> CONTENT -> MEMBERSHIP.
// A specific filter (a notification id, e.g. 9 or 0x02000001) delivers
// exactly that id when pending, regardless of listener order. v1.3's
// single global order could hand a notification to the wrong listener
// (consuming it before the listener actually waiting for it polled),
// which hangs the Online=1 boot after PROFILESETTINGCHANGED while the
// Online=0 boot happens not to block on the missing ids.
// UI hide is armed by a short timer thread (plus the v1.3 poll-count
// as fallback) and all pending flags become deliverable at hide, as in
// the reference. Param values mirror v1.2/v1.3 exactly.
static CRITICAL_SECTION g_notifyLock;
static volatile LONG g_notifyLockInit = 0;
static void notify_lock_init() {
    if (InterlockedCompareExchange(&g_notifyLockInit, 1, 0) == 0) {
        InitializeCriticalSection(&g_notifyLock);
    }
}
// Independent pending flags, armed at UI hide: index by area order.
static int g_uiStage = 0;  // 0 show pending, 1 waiting (timer), 2 hide pending, 3 done
static int g_nTimer = 0;
static bool g_pend[8] = {true, true, true, true, true, true, true, true};
// SIGNIN, STORAGE, PROFILE, INPUTDEV, INPUTCFG, LIVECONN, LIVECONTENT, LIVEMEMBER
static const ULONG_PTR kSignMask = 1;  // user 0 signed in

struct PendInfo {
    DWORD id;
    const char *name;
    ULONG_PTR param;
    bool hasParam;
};
static const PendInfo kPend[8] = {
    {10,         "SIGNINCHANGED",      kSignMask, true},   // XN_SYS_SIGNINCHANGED
    {0x0B,       "STORAGEDEVICESCHANGED", 0,      false},  // XN_SYS_STORAGEDEVICESCHANGED
    {0x0E,       "PROFILESETTINGCHANGED", kSignMask, true},  // XN_SYS_PROFILESETTINGCHANGED
    {0x12,       "INPUTDEVICESCHANGED",   0,      false},  // XN_SYS_INPUTDEVICESCHANGED
    {0x10013,    "INPUTDEVICECONFIGCHANGED", kSignMask, true},  // XN_SYS_INPUTDEVICECONFIGCHANGED
    {0x02000001, "LIVE_CONNECTIONCHANGED", 0x80151000, true},   // XN_LIVE_CONNECTIONCHANGED; param->state2 (handler 0x70D1B0)
    {0x02000007, "LIVE_CONTENT_INSTALLED", 0,     false},  // XN_LIVE_CONTENT_INSTALLED
    {0x02000008, "LIVE_MEMBERSHIP_PURCHASED", 0,  false},  // XN_LIVE_MEMBERSHIP_PURCHASED
};

static int pend_index(DWORD id) {
    for (int i = 0; i < 8; i++) {
        if (kPend[i].id == id) return i;
    }
    return -1;
}

// Listener registry: handle (mutex, as in the reference) + area mask.
struct ListenerInfo {
    HANDLE h;
    ULONGLONG area;
};
static ListenerInfo g_listeners[32];
static int g_listenersN = 0;
static int find_listener_locked(HANDLE h) {
    for (int i = 0; i < g_listenersN; i++) {
        if (g_listeners[i].h == h) return i;
    }
    return -1;
}

// Timer thread: arms UI hide shortly after the show is delivered and
// pulses every listener (SetEvent is a no-op on mutex handles, exactly
// as in the reference; harmless if it ever succeeds).
static DWORD WINAPI sysui_timer_thread(LPVOID p) {
    (void)p;
    Sleep(20);
    HANDLE hs[32];
    int n = 0;
    notify_lock_init();
    EnterCriticalSection(&g_notifyLock);
    if (g_uiStage == 1) g_uiStage = 2;
    n = g_listenersN;
    for (int i = 0; i < n; i++) hs[i] = g_listeners[i].h;
    LeaveCriticalSection(&g_notifyLock);
    for (int i = 0; i < n; i++) SetEvent(hs[i]);
    return 0;
}

__declspec(dllexport) HANDLE WINAPI XNotifyCreateListener(ULONGLONG qwAreas) {
    trace_entry("XNotifyCreateListener");
    ensure_init();
    notify_lock_init();
    // Signaled dummy handle (mutex, as in the reference): the game may
    // WaitForSingleObject on the listener handle before polling.
    HANDLE h = CreateMutexA(NULL, FALSE, NULL);
    EnterCriticalSection(&g_notifyLock);
    if (g_listenersN < 32) {
        g_listeners[g_listenersN].h = h;
        g_listeners[g_listenersN].area = qwAreas;
        g_listenersN++;
    }
    LeaveCriticalSection(&g_notifyLock);
    SetEvent(h);
    logf("XNotifyCreateListener area=0x%llX -> mutex %p", qwAreas, h);
    return h;
}
__declspec(dllexport) BOOL WINAPI XNotifyGetNext(HANDLE hNotification, DWORD dwMsgFilter, PDWORD pdwId, PULONG_PTR pParam) {
    trace_entry("XNotifyGetNext");
    ensure_init();
    notify_lock_init();
    ResetEvent(hNotification);
    // Log bookkeeping (filled under the lock, written after releasing
    // it so file I/O never runs inside the critical section).
    static unsigned long s_callNo = 0;
    unsigned long callNo;
    BOOL deliver = FALSE;
    DWORD deliverId = 0;
    ULONG_PTR deliverParam = 0;
    bool deliverHasParam = false;
    char deliverName[48] = "-";
    char reason[64] = "nothing pending";
    int uiStageAfter;
    ULONGLONG area = 0;
    bool known = false;
    bool badArea = false;
    EnterCriticalSection(&g_notifyLock);
    callNo = ++s_callNo;
    int li = find_listener_locked(hNotification);
    if (li >= 0) {
        known = true;
        area = g_listeners[li].area;
    } else {
        area = 0xFF;  // unknown handle: fall back to all areas
    }
    if (dwMsgFilter != 0) {
        // Reference area check: bit ((areaOf(filter) << 1) | 1) must be
        // present in the listener's area mask.
        ULONGLONG need = (ULONGLONG)(((((dwMsgFilter >> 25) & 0x3F) << 1) | 1));
        if ((area & need) == 0) badArea = true;
    }
    if (badArea) {
        _snprintf(reason, sizeof(reason), "bad area for filter");
    } else {
        // UI show/hide timer fallback: count polls while waiting. The
        // timer thread normally arms hide first; either path sets
        // stage 2 only from stage 1.
        if (g_uiStage == 1) {
            if (++g_nTimer < 60) {
                _snprintf(reason, sizeof(reason), "UI waiting timer=%d", g_nTimer);
            } else {
                g_uiStage = 2;
            }
        }
        // Selection. effPend >= 0 means deliver kPend[effPend];
        // effUI means deliver the UI show/hide transition.
        int effPend = -1;
        bool effUI = false;
        ULONG_PTR effUIparam = 0;
        if (dwMsgFilter == 9) {  // XN_SYS_UI, specific
            if (g_uiStage == 0) { effUI = true; effUIparam = 1; }
            else if (g_uiStage == 2) { effUI = true; effUIparam = 0; }
            else if (g_uiStage == 3) _snprintf(reason, sizeof(reason), "SYS_UI already done");
            else if (g_uiStage == 1) { /* reason set by timer above */ }
        } else if (dwMsgFilter == 0 || dwMsgFilter == 1) {
            // Generic: remap by this listener's areas, system first.
            if ((area & 1) && g_uiStage == 0) { effUI = true; effUIparam = 1; }
            else if ((area & 1) && g_uiStage == 2) { effUI = true; effUIparam = 0; }
            else if (g_uiStage == 3) {
                if (area & 1) {
                    for (int i = 0; i < 5 && effPend < 0; i++) {
                        if (g_pend[i]) effPend = i;
                    }
                }
                if (effPend < 0 && (area & 2)) {
                    for (int i = 5; i < 8 && effPend < 0; i++) {
                        if (g_pend[i]) effPend = i;
                    }
                }
                if (effPend < 0) _snprintf(reason, sizeof(reason), "all delivered for area");
            } else if (g_uiStage == 1) {
                /* reason set by timer above */
            } else {
                _snprintf(reason, sizeof(reason), "UI not done stage=%d", g_uiStage);
            }
        } else {
            // Specific notification id.
            int idx = pend_index(dwMsgFilter);
            if (idx >= 0) {
                if (g_uiStage != 3) {
                    _snprintf(reason, sizeof(reason), "UI not done stage=%d", g_uiStage);
                } else if (g_pend[idx]) {
                    effPend = idx;
                } else {
                    _snprintf(reason, sizeof(reason), "%s already delivered", kPend[idx].name);
                }
            } else {
                _snprintf(reason, sizeof(reason), "unknown filter");
            }
        }
        if (effUI) {
            deliver = TRUE;
            deliverId = 9;
            deliverParam = effUIparam;
            deliverHasParam = true;
            if (effUIparam) {
                _snprintf(deliverName, sizeof(deliverName), "SYS_UI show");
                g_uiStage = 1;
                g_nTimer = 0;
                // Arm the hide timer (reference spawns it here too).
                CreateThread(NULL, 0, sysui_timer_thread, NULL, 0, NULL);
            } else {
                _snprintf(deliverName, sizeof(deliverName), "SYS_UI hide");
                g_uiStage = 3;
            }
        } else if (effPend >= 0) {
            deliver = TRUE;
            deliverId = kPend[effPend].id;
            deliverParam = kPend[effPend].param;
            deliverHasParam = kPend[effPend].hasParam;
            _snprintf(deliverName, sizeof(deliverName), "%s", kPend[effPend].name);
            g_pend[effPend] = false;
        }
    }
    if (deliver) {
        if (pdwId) *pdwId = deliverId;
        if (deliverHasParam && pParam) *pParam = deliverParam;
        SetEvent(hNotification);
    }
    uiStageAfter = g_uiStage;
    LeaveCriticalSection(&g_notifyLock);
    // First 200 calls, plus every later successful delivery (rare):
    // enough to cover the whole boot sequence without flooding the log
    // if the game keeps polling after a hang, while never losing a
    // delivery record.
    if (callNo <= 200 || deliver) {
        if (deliver) {
            logf("XNotifyGetNext #%lu h=%p area=0x%llX filter=%lu (0x%lX) -> TRUE id=%lu %s param=%lu uiStage=%d",
                 callNo, hNotification, area,
                 (unsigned long)dwMsgFilter, (unsigned long)dwMsgFilter,
                 (unsigned long)deliverId, deliverName,
                 deliverHasParam ? (unsigned long)deliverParam : 0UL, uiStageAfter);
        } else {
            logf("XNotifyGetNext #%lu h=%p area=0x%llX filter=%lu (0x%lX) -> FALSE %s uiStage=%d%s",
                 callNo, hNotification, area,
                 (unsigned long)dwMsgFilter, (unsigned long)dwMsgFilter,
                 reason, uiStageAfter, known ? "" : " (unknown listener)");
        }
    }
    SetLastError(NO_ERROR);
    return deliver;
}
__declspec(dllexport) DWORD WINAPI XNotifyPositionUI(DWORD dwPosition) {
    trace_entry("XNotifyPositionUI");
    (void)dwPosition;
    trace_entry("XNotifyPositionUI");
    return 0;
}
__declspec(dllexport) DWORD WINAPI XGetOverlappedExtendedError(PXOVERLAPPED pOverlapped) {
    trace_entry("XGetOverlappedExtendedError");
    return pOverlapped ? pOverlapped->dwExtendedError : 0;
}
__declspec(dllexport) DWORD WINAPI XGetOverlappedResult(PXOVERLAPPED pOverlapped, DWORD *pResult, DWORD bWait) {
    trace_entry("XGetOverlappedResult");
    (void)bWait;
    if (pResult) *pResult = 0;
    return pOverlapped ? pOverlapped->dwExtendedError : 0;
}
__declspec(dllexport) int WINAPI XCancelOverlapped(DWORD a1) {
    trace_entry("XCancelOverlapped");
    (void)a1;
    return 0;
}
__declspec(dllexport) int WINAPI XShowSigninUI(DWORD cPanes, DWORD dwFlags) {
    trace_entry("XShowSigninUI");
    (void)cPanes; (void)dwFlags;
    trace_entry("XShowSigninUI");
    return 0;
}
__declspec(dllexport) int WINAPI XShowGuideUI(DWORD a1) {
    trace_entry("XShowGuideUI"); (void)a1; return 0; }
__declspec(dllexport) int WINAPI XShowFriendsUI(DWORD a1) {
    trace_entry("XShowFriendsUI"); (void)a1; return 0; }
__declspec(dllexport) int WINAPI XShowGamerCardUI(DWORD a1, DWORD a2, DWORD a3) {
    trace_entry("XShowGamerCardUI");
    (void)a1; (void)a2; (void)a3;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XShowMessageBoxUI(DWORD dwUserIndex, LPCWSTR wszTitle, LPCWSTR wszText,
                                                     DWORD cButtons, LPCWSTR *pwszButtons, DWORD dwFocusButton,
                                                     DWORD dwFlags, MESSAGEBOX_RESULT *pResult,
                                                     XOVERLAPPED *pOverlapped) {
    trace_entry("XShowMessageBoxUI");
    (void)dwUserIndex; (void)wszTitle; (void)wszText; (void)cButtons; (void)pwszButtons;
    (void)dwFocusButton; (void)dwFlags; (void)pOverlapped;
    if (pResult) pResult->dwButtonPressed = 0;
    return 0;
}

// ---------------------------------------------------------------- protected data / storage / live misc
__declspec(dllexport) HRESULT WINAPI XLiveProtectData(BYTE *pInBuffer, DWORD dwInDataSize, BYTE *pOutBuffer,
                                                       DWORD *pDataSize, HANDLE handle) {
    trace_entry("XLiveProtectData");
    (void)handle;
    if (pDataSize && *pDataSize < dwInDataSize) {
        *pDataSize = dwInDataSize;
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    }
    if (pOutBuffer && pInBuffer) memcpy(pOutBuffer, pInBuffer, dwInDataSize);
    if (pDataSize) *pDataSize = dwInDataSize;
    return 0;
}
__declspec(dllexport) HRESULT WINAPI XLiveUnprotectData(BYTE *pInBuffer, DWORD dwInDataSize, BYTE *pOutBuffer,
                                                         DWORD *pDataSize, PHANDLE pHandle) {
    trace_entry("XLiveUnprotectData");
    (void)pHandle;
    if (pDataSize && *pDataSize < dwInDataSize) {
        *pDataSize = dwInDataSize;
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);
    }
    if (pOutBuffer && pInBuffer) memcpy(pOutBuffer, pInBuffer, dwInDataSize);
    if (pDataSize) *pDataSize = dwInDataSize;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XLiveCreateProtectedDataContext(DWORD *dwType, PHANDLE pHandle) {
    trace_entry("XLiveCreateProtectedDataContext");
    (void)dwType;
    if (pHandle) {
        *pHandle = CreateMutexA(NULL, FALSE, NULL);
        return 0;
    }
    return 1;
}
__declspec(dllexport) DWORD WINAPI XLiveQueryProtectedDataInformation(HANDLE h, DWORD *p) {
    trace_entry("XLiveQueryProtectedDataInformation");
    (void)h; (void)p;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XLiveCloseProtectedDataContext(HANDLE h) {
    trace_entry("XLiveCloseProtectedDataContext");
    if (h) CloseHandle(h);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XStorageUploadFromMemory(DWORD dwUserIndex, const WCHAR *wszServerPath,
                                                            DWORD dwBufferSize, const BYTE *pbBuffer,
                                                            PXOVERLAPPED pOverlapped) {
    trace_entry("XStorageUploadFromMemory");
    (void)dwUserIndex; (void)wszServerPath; (void)dwBufferSize; (void)pbBuffer;
    set_overlapped(pOverlapped, 0);
    return 0;
}
__declspec(dllexport) int WINAPI XStorageBuildServerPathByXuid(int a1, int a2, int a3, int a4, int a5, int a6,
                                                               int a7, int a8) {
    trace_entry("XStorageBuildServerPathByXuid");
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XStorageBuildServerPath(DWORD dwUserIndex, XSTORAGE_FACILITY StorageFacility,
                                                           const void *pvStorageFacilityInfo,
                                                           DWORD dwStorageFacilityInfoSize, LPCWSTR *pwszItemName,
                                                           WCHAR *pwszServerPath, DWORD *pdwServerPathLength) {
    trace_entry("XStorageBuildServerPath");
    (void)dwUserIndex; (void)StorageFacility; (void)pvStorageFacilityInfo; (void)dwStorageFacilityInfoSize;
    (void)pwszItemName;
    if (pwszServerPath) pwszServerPath[0] = 0;
    if (pdwServerPathLength) *pdwServerPathLength = 0;
    return 0;
}
__declspec(dllexport) DWORD WINAPI XStorageDownloadToMemory(DWORD dwUserIndex, const WCHAR *wszServerPath,
                                                            DWORD dwBufferSize, const BYTE *pbBuffer,
                                                            DWORD cbResults,
                                                            XSTORAGE_DOWNLOAD_TO_MEMORY_RESULTS *pResults,
                                                            PXOVERLAPPED pOverlapped) {
    trace_entry("XStorageDownloadToMemory");
    (void)dwUserIndex; (void)dwBufferSize; (void)cbResults;
    set_overlapped(pOverlapped, 0);
    if (pResults) {
        pResults->dwBytesTotal = 0;
        pResults->xuidOwner = g_myXuid;
    }
    FILE *fp = wszServerPath ? _wfopen(wszServerPath, L"rb") : NULL;
    if (!fp) return (DWORD)-1;
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    if ((long)dwBufferSize < size) {
        fclose(fp);
        return ERROR_INSUFFICIENT_BUFFER;
    }
    fseek(fp, 0, SEEK_SET);
    if (pbBuffer) fread((void *)pbBuffer, 1, size, fp);
    fclose(fp);
    if (pResults) pResults->dwBytesTotal = (DWORD)size;
    return 0;
}
__declspec(dllexport) int WINAPI XLiveRender() {
    voice_hud_render();
    return 0;
}
__declspec(dllexport) int WINAPI XLiveOnCreateDevice(DWORD a1, DWORD a2) {
    trace_entry("XLiveOnCreateDevice");
    voice_hud_on_create_device((void *)(ULONG_PTR)a1, (void *)(ULONG_PTR)a2);
    return 0;
}
__declspec(dllexport) HRESULT WINAPI XLiveOnDestroyDevice() {
    trace_entry("XLiveOnDestroyDevice");
    voice_hud_on_destroy_device();
    return 0;
}
__declspec(dllexport) int WINAPI XLiveOnResetDevice(DWORD a1) {
    trace_entry("XLiveOnResetDevice");
    voice_hud_on_reset_device((void *)(ULONG_PTR)a1);
    return 0;
}
__declspec(dllexport) int WINAPI XLivePreTranslateMessage(DWORD a1) {
    if (a1 > 0x10000 && a1 < 0x7FFF0000) voice_hud_pretranslate_msg((const MSG *)(ULONG_PTR)a1);
    return 0;
}
__declspec(dllexport) DWORD WINAPI XLiveLess_5377(int a1, int a2, int a3, int a4, int a5, int a6, int a7) {
    trace_entry("XLiveLess_5377");
    {
        static int n = 0;
        n++;
        if (n <= 20 || (n % 200) == 0)
            logf("5377 #%d args=%08X %08X %d %08X %d %08X %08X", n, a1, a2, a3, a4, a5, a6, a7);
    }
    // B1 fix: validator 0x70FA10 requires return 0 (0x70FC67 jne fail), AND
    // the callee must fill the output buffer a6 (size a5 = 8 + count*0x18,
    // count = a3): caller presets only *(buf)=0; wrapper reads [buf+4] as the
    // elements pointer (buf+8) at 0x710C91 - leaving it untouched faults at
    // 0x710C94. Guarded: only write when the validator shape matches.
    DWORD buf = (DWORD)a6;
    if (buf > 0x10000 && buf < 0x7FFF0000 && a5 >= 8 && a5 < 0x100000) {
        __try {
            *(DWORD *)(ULONG_PTR)(buf + 4) = buf + 8;
            if (a3 > 0 && a3 < 256 && a5 == 8 + a3 * 0x18)
                memset((void *)(ULONG_PTR)(buf + 8), 0, (size_t)(a5 - 8));
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    return 0;
}

}  // extern "C"

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_hDll = hModule;
        DisableThreadLibraryCalls(hModule);
    } else if (reason == DLL_PROCESS_DETACH) {
        InterlockedExchange(&g_discStop, 1);
        xlp_wan_stop(false);
        voice_stop(false);
    }
    return TRUE;
}
