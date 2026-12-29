import sys, re, os, struct, hashlib
sys.path.insert(0, os.environ.get('DSPTDE_OPENCODE_DIR', os.path.dirname(os.path.abspath(__file__))))
import fn

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.environ.get('DSPTDE_TOOLS_DIR', os.path.join(REPO_ROOT, 'src'))
SRC = os.path.join(TOOLS, 'xlivelite.cpp')
DLL = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'xlive.dll')
src = open(SRC, encoding='utf-8', errors='replace').read()

fail = 0

def get_func_body(fn_name):
    m = re.search(r'static (?:void|bool|int|DWORD)(?: __cdecl)? ' + fn_name + r'\([^)]*\)\s*\{', src)
    if not m:
        return ''
    start = src.find('{', m.start())
    depth = 0
    for idx in range(start, len(src)):
        if src[idx] == '{': depth += 1
        elif src[idx] == '}':
            depth -= 1
            if depth == 0:
                return src[start:idx + 1]
    return ''

print('--- 1) hook byte patterns vs DATA.exe (k127_ + k128_ + k129_ + k130_) ---')
pats = re.findall(r'static const BYTE (k1(?:2[789]|30)_\w+)\[\d+\]\s*=\s*\{([^}]*)\};\s*install_one_hook\(0x([0-9A-Fa-f]+),\s*\1,\s*(\d+)', src)
c127 = sum(1 for p in pats if p[0].startswith('k127_'))
c128 = sum(1 for p in pats if p[0].startswith('k128_'))
c129 = sum(1 for p in pats if p[0].startswith('k129_'))
c130 = sum(1 for p in pats if p[0].startswith('k130_'))
print(f'patterns total={len(pats)} k127={c127} k128={c128} k129={c129} k130={c130}')
if len(pats) != 67 or c127 != 28 or c128 != 6 or c129 != 25 or c130 != 8:
    print(f'BAD: expected total=67 (28+6+25+8), got {len(pats)} ({c127}+{c128}+{c129}+{c130})')
    fail += 1

bad_bytes = 0
for name, hexs, va_s, ln_s in pats:
    va = int(va_s, 16)
    ln = int(ln_s)
    exp = bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]+)', hexs))
    o = fn.va2off(va)
    got = fn.data[o:o + ln]
    if got != exp or len(exp) != ln:
        bad_bytes += 1
        print('BAD BYTES', name, hex(va), 'exp', exp.hex(), 'got', got.hex())
print('ALL BYTE PATTERNS OK' if bad_bytes == 0 else f'BAD_BYTES={bad_bytes}')
fail += bad_bytes

print('--- 2) k129_ + k130_ instruction boundaries & no relative branches ---')
rel_opcodes = {0xE8, 0xE9, 0xEB, 0xE0, 0xE1, 0xE2, 0xE3} | set(range(0x70, 0x80))
bad_bnd = 0
for name, hexs, va_s, ln_s in pats:
    if not (name.startswith('k129_') or name.startswith('k130_')):
        continue
    va = int(va_s, 16)
    ln = int(ln_s)
    if not (5 <= ln <= 16):
        print(f'BAD LEN {name} @0x{va:08X} len={ln}')
        bad_bnd += 1
        continue
    o = fn.va2off(va)
    off_acc = 0
    rel_bad = False
    for ins in fn.md.disasm(fn.data[o:o + ln + 16], va):
        if off_acc < ln:
            b0 = fn.data[fn.va2off(ins.address)]
            b1 = fn.data[fn.va2off(ins.address) + 1] if ins.size > 1 else 0
            if b0 in rel_opcodes or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
                rel_bad = True
            off_acc += ins.size
        else:
            break
    if off_acc != ln or rel_bad:
        print(f'BAD BOUNDARY/REL {name} @0x{va:08X} acc={off_acc} ln={ln} rel_bad={rel_bad}')
        bad_bnd += 1
print('ALL K129+K130 BOUNDARIES & REL CHECK OK' if bad_bnd == 0 else f'BAD_BND={bad_bnd}')
fail += bad_bnd

print('--- 3) duplicate VA check across all install_one_hook calls ---')
all_vas = [int(x, 16) for x in re.findall(r'install_one_hook\(0x([0-9A-Fa-f]+)', src)]
seen = {}
dups = []
for v in all_vas:
    seen[v] = seen.get(v, 0) + 1
for v, c in seen.items():
    if c > 1:
        dups.append((hex(v), c))
print(f'total install_one_hook calls={len(all_vas)} unique={len(seen)} dups={dups} (expect 208 unique)')
if dups or len(seen) != 208:
    print('BAD: duplicate hook VAs or unexpected unique count!')
    fail += len(dups) + (0 if len(seen) == 208 else 1)

print('--- 4) Pattern-C fix check (8 hooks) ---')
fixed_hooks = [
    'diag127_72B3C0_hook', 'diag127_72D4B0_hook', 'diag127_71E350_hook',
    'diag127_71EBD0_hook', 'diag127_71ECB0_hook',
    'diag129_72DCF0_hook', 'diag129_72C940_hook',
    'diag130_72B4B0_hook',
]
okC = 0
for h in fixed_hooks:
    m = re.search(r'static void ' + h + r'\(\)\s*(?://[^\n]*)?\n?\s*\{(.*?)\n\}\n', src, re.S)
    body = m.group(1) if m else ''
    c2c = body.count('push dword ptr [esp + 0x2C]')
    c24 = body.count('push dword ptr [esp + 0x24]')
    good = (c2c == 2 and c24 == 1)
    print(f'  {h}: {"OK" if good else "BAD"} (push0x2C={c2c}, push0x24={c24})')
    if good:
        okC += 1
    else:
        fail += 1
print('PATTERN-C OK' if okC == len(fixed_hooks) else f'PATTERN-C BAD {okC}/{len(fixed_hooks)}')

print('--- 5) permanent prohibitions check ---')
sup = src.count('synthetic type3 SUPPRESSED')
has_726e80 = 0x00726E80 in seen
has_d5523b = '0x00D5523B' in src
okc0 = src.count('okc = 0;')
print(f'  synthetic type3 SUPPRESSED count={sup} (expect 2)')
print(f'  okc = 0; count={okc0} (expect >=2)')
print(f'  install_one_hook(0x00726E80) present={has_726e80} (expect False)')
print(f'  gate 0x00D5523B present={has_d5523b} (expect True)')
if sup != 2 or has_726e80 or not has_d5523b or okc0 < 2:
    fail += 1

print('--- 6) diag127_entry call count ---')
d127_calls = src.count('call diag127_entry')
print(f'  call diag127_entry count={d127_calls} (expect 50 = 46 + 4)')
if d127_calls != 50:
    fail += 1

print('--- 7) B2c-130 symbol checks ---')
req_syms = ['fill_xnaddr_ex', 'fill_xnaddr_local', 'fill_xnaddr_peer', 'sess_port_unmap']
for sym in req_syms:
    cnt = len(re.findall(r'\b' + sym + r'\b', src))
    print(f'  {sym}: count={cnt}')
    if cnt < 2:
        print(f'  BAD: {sym} missing or unused')
        fail += 1
stray_fill = re.findall(r'\bfill_xnaddr\s*\(', src)
print(f'  stray fill_xnaddr( calls={len(stray_fill)} (expect 0)')
if stray_fill:
    fail += 1

print('--- 9) B2c-131 post-call safety check ---')
for h in ('diagDCB480_hook', 'diagDCB4D0_hook', 'diagDD2310_hook'):
    m = re.search(r'__declspec\(naked\)\s+static void ' + h + r'\(\)\s*\{(.*?)\n\}', src, re.S)
    if not m:
        print(f'  BAD: missing {h}')
        fail += 1
        continue
    body = m.group(1)
    code_only = re.sub(r'//.*', '', body)
    has_jmp = 'jmp dword ptr [' in code_only
    has_call = 'call dword ptr [' in code_only
    has_ret = re.search(r'\bret\b', code_only) is not None
    good = has_jmp and (not has_call) and (not has_ret)
    print(f'  {h}: {"OK" if good else "BAD"} (jmp={has_jmp}, call_tramp={has_call}, ret={has_ret})')
    if not good:
        fail += 1

tramp_to_va = {}
for m in re.finditer(r'install_one_hook\(0x([0-9A-Fa-f]+),\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*&(\w+)', src):
    tramp_to_va[m.group(2)] = int(m.group(1), 16)

bad_post = 0
for m in re.finditer(r'__declspec\(naked\)\s+static void (\w+)\(\)\s*\{(.*?)\n\}', src, re.S):
    name, body = m.group(1), m.group(2)
    if name == 'peer_tick_hook':
        continue
    code_only = re.sub(r'//.*', '', body)
    calls = re.findall(r'call dword ptr \[(\w+)\]', code_only)
    if not calls:
        continue
    for tramp in calls:
        va = tramp_to_va.get(tramp)
        if va is None:
            print(f'  WARN: {name} calls unknown tramp {tramp}')
            bad_post += 1
            continue
        o = fn.va2off(va)
        chunk = fn.data[o:o + 2048]
        end = chunk.find(b'\xcc\xcc\xcc')
        if end < 0:
            end = 1024
        rets = set()
        for ins in fn.md.disasm(chunk[:end], va):
            if ins.mnemonic == 'ret':
                rets.add(f'ret {ins.op_str}'.strip())
        bad_rets = [r for r in sorted(rets) if r != 'ret']
        if bad_rets:
            print(f'  BAD POST-CALL HOOK {name} -> 0x{va:08X} ({tramp}): has ret N = {bad_rets}')
            bad_post += 1
        else:
            print(f'  post-call {name} -> 0x{va:08X} ({tramp}): OK (rets={sorted(rets)})')
fail += bad_post

print('--- 10) B2c-132/136/138 lean-mode gate check ---')
has_dh_false = bool(re.search(r'static\s+bool\s+g_diagHooks\s*=\s*false\s*;', src))
has_vl_false = bool(re.search(r'static\s+bool\s+g_verboseLog\s*=\s*false\s*;', src))
print(f'  g_diagHooks=false: {has_dh_false}, g_verboseLog=false: {has_vl_false}')
if not has_dh_false or not has_vl_false:
    fail += 1

essential_31 = {
    0x00C15610, 0x00B2B820, 0x00C15400, 0x00B26CF0,
    0x00B341D0, 0x00B2DA10, 0x00B34040, 0x00B31890, 0x00B336F0,
    0x00C141FE, 0x00DDA650, 0x00DDC340, 0x00D56110, 0x00720B80,
    0x00732A40, 0x00704160, 0x00D91330, 0x00D91480, 0x00D913F0,
    0x00D91497, 0x00D91536, 0x00DDBE9D, 0x00BDC7A0,
    0x00D8172F, 0x00FF92B2, 0x00E74440, 0x00E97387,
    0x00D8EE80, 0x00D71310, 0x00E74A8F, 0x00C69340,
    0x00C45F1C, 0x00C39002,
}
peer_body = get_func_body('install_peer_hooks')
parts = peer_body.split('if (!g_diagHooks) return;')
if len(parts) != 2:
    print(f'  BAD: expected exactly 1 "if (!g_diagHooks) return;" in install_peer_hooks, got {len(parts)-1}')
    fail += 1
else:
    before_vas = {int(x, 16) for x in re.findall(r'install_one_hook\(0x([0-9A-Fa-f]+)', parts[0])}
    after_vas  = {int(x, 16) for x in re.findall(r'install_one_hook\(0x([0-9A-Fa-f]+)', parts[1])}
    after_k = re.findall(r'static const BYTE (k1(?:2[789]|30)_\w+)\[\d+\]', parts[1])
    missing = sorted(hex(x) for x in (essential_31 - before_vas))
    extra   = sorted(hex(x) for x in (before_vas - essential_31))
    leaked  = sorted(hex(x) for x in (essential_31 & after_vas))
    print(f'  install_peer_hooks BEFORE={len(before_vas)} (expect 33), AFTER={len(after_vas)}, k127-k130_in_AFTER={len(after_k)} (expect 67)')
    if missing or extra or leaked or len(after_k) != 67:
        print(f'  BAD: missing={missing} extra={extra} leaked={leaked} after_k={len(after_k)}')
        fail += 1

guest_body = get_func_body('install_guest_hooks')
gp = guest_body.split('if (g_diagHooks)')
guest_ok = (len(gp) == 2 and '0x00C0BEB0' in gp[0] and '0x00C0FED0' in gp[1])
print(f'  install_guest_hooks gate: {"OK" if guest_ok else "BAD"}')
if not guest_ok:
    fail += 1

qos_body = get_func_body('install_qos_hooks')
qp = qos_body.split('if (g_diagHooks)')
qos_ok = (len(qp) == 2 and '0x0073A080' in qp[0] and all(v in qp[1] for v in ('0x0073B340', '0x00C0FEA0', '0x00744330')))
print(f'  install_qos_hooks gate: {"OK" if qos_ok else "BAD"}')
if not qos_ok:
    fail += 1

print('--- 11) B2c-133 UAF safety check ---')
has_live_def = bool(re.search(r'static\s+bool\s+sos_entry_is_live\s*\(', src))
req_body = get_func_body('peer_summon_request_check')
idx_live = req_body.find('sos_entry_is_live(g_signs[i].entry')
idx_write = req_body.find('*(BYTE *)(ULONG_PTR)(g_signs[i].entry + 0x8B) = 0;')
idx_clear = req_body.find('g_signs[i].entry = 0;')
uaf_ok = has_live_def and idx_live >= 0 and idx_write > idx_live and idx_clear >= 0
print(f'  sos_entry_is_live def={has_live_def} call_idx={idx_live} write_idx={idx_write} clear_idx={idx_clear} -> {"OK" if uaf_ok else "BAD"}')
if not uaf_ok:
    fail += 1

seed_body = get_func_body('peer_sign_seed_check')
seed_clear = 'g_ackEntry = 0;' in seed_body
print(f'  peer_sign_seed_check clears stale g_ackEntry: {"OK" if seed_clear else "BAD"}')
if not seed_clear:
    fail += 1

has_fab_pool = ('fabPool[8][MAX_PEERS][48]' in src) and ('peerNameWPool[8][MAX_PEERS][32]' in src)
print(f'  XSessionSearchEx 8xMAX_PEERS ring buffer: {"OK" if has_fab_pool else "BAD"}')
if not has_fab_pool:
    fail += 1

print('--- 12) B2c-134 sign-registration guard check ---')
reg_body = get_func_body('register_sign_obj')
idx_fb = seed_body.find('fallbackEn')
idx_ty = reg_body.find('(objTy & 0xFF) == 0')
idx_lr = reg_body.find('g_lastRegPair0 = g_ackPair0;')
s134_seed = (idx_fb >= 0 and idx_ty >= 0 and idx_lr > idx_ty)
print(f'  fallbackEn={idx_fb>=0} type22_before_lastReg={idx_ty>=0 and idx_lr>idx_ty} -> {"OK" if s134_seed else "BAD"}')
if not s134_seed:
    fail += 1

c154_body = get_func_body('diagC15400_log')
s134_c154 = 'sos_entry_is_live(g_ackEntry, pr18, pr1C)' in c154_body
print(f'  diagC15400_log guards live g_ackEntry: {"OK" if s134_c154 else "BAD"}')
if not s134_c154:
    fail += 1

c141_body = get_func_body('diagC141FE_log')
idx_t4 = c141_body.find('if (t4 == 0)')
idx_pend = c141_body.find('InterlockedExchange(&g_ackPending, 1);')
s134_c141 = (idx_t4 >= 0 and idx_pend > idx_t4)
print(f'  diagC141FE_log checks t4==0 before g_ackPending: {"OK" if s134_c141 else "BAD"}')
if not s134_c141:
    fail += 1

print('--- 13) B2c-135 seamless & auto-summon verification ---')
b135_bytes = [
    (0x00F90DE4, bytes([0x50, 0x0D, 0xF9, 0x00]), 'F90D30 jmptbl[1] White/Sunbro'),
    (0x00F90E7D, bytes([0x01]), 'F90E40 bytetbl[1] White isGhost'),
    (0x00D92770, bytes([0x83, 0xEC, 0x18]), 'GetMultiWallNum prologue'),
    (0x00D927EC, bytes([0xC3]), 'GetMultiWallNum plain ret'),
    (0x00F28CE1, bytes([0x8B, 0x35, 0x4C, 0xFE, 0x3D, 0x01]), 'F281C0 area-change branch'),
    (0x00C14ED6, bytes([0xC2, 0x04, 0x00]), 'C14DF0 ret 4 epilogue'),
]
for va, exp, label in b135_bytes:
    o = fn.va2off(va)
    got = fn.data[o:o + len(exp)]
    ok = (got == exp)
    print(f'  DATA.exe {label} @0x{va:08X}: {"OK" if ok else "BAD"} (got={got.hex(" ").upper()})')
    if not ok:
        fail += 1
jmp_ok = (0x00F28CE1 + 2 + 0x2A == 0x00F28D0D)
print(f'  F28CE1 jmp target == 0x00F28D0D: {"OK" if jmp_ok else "BAD"}')
if not jmp_ok:
    fail += 1

seam_body = get_func_body('apply_coop_seamless_patches')
init_m = re.search(r'static void ensure_init\(\)\s*\{', src)
init_body = ''
if init_m:
    st = src.find('{', init_m.start())
    dp = 0
    for idx in range(st, len(src)):
        if src[idx] == '{': dp += 1
        elif src[idx] == '}':
            dp -= 1
            if dp == 0:
                init_body = src[st:idx + 1]
                break
seam_vas = ['0x00F90DE4', '0x00F90E7D', '0x00D92770', '0x00F28CE1', '0x01341B2D', '0x00E9342C', '0x00E93448', '0x00D81784', '0x00DD9DF9']
seam_ok = bool(seam_body) and ('apply_coop_seamless_patches();' in init_body) and all(v in seam_body for v in seam_vas)
print(f'  apply_coop_seamless_patches & ensure_init call: {"OK" if seam_ok else "BAD"}')
if not seam_ok:
    fail += 1

estus_body = get_func_body('coop_estus_param_check')
prep_body = get_func_body('peer_prepare')
estus_ok = (bool(estus_body) and 'coop_estus_param_check();' in prep_body
            and '0x013DABE4' in estus_body and 'repo + 0x78' in estus_body and 'cap + 0x20' in estus_body
            and 'id >= 200 && id <= 215' in estus_body and '|= 0x04' in estus_body)
print(f'  coop_estus_param_check & peer_prepare call: {"OK" if estus_ok else "BAD"}')
if not estus_ok:
    fail += 1

send_body = get_func_body('peer_sign_send_check')
bc_ok = ('0x00C14DF0' in src and 'sign_broadcast0_call' in send_body
         and 'sos_entry_is_live(g_capEntry, g_capPair0, g_capPair1)' in send_body)
print(f'  sign_broadcast0_call (0x00C14DF0) & live guard: {"OK" if bc_ok else "BAD"}')
if not bc_ok:
    fail += 1

dda_body = get_func_body('diagDDA650_log')
idx_cap = dda_body.find('g_signCopyObj = obj;')
idx_thr = dda_body.find('n > 30')
dda_ok = (idx_cap >= 0 and idx_thr > idx_cap)
print(f'  diagDDA650_log capture before throttle: {"OK" if dda_ok else "BAD"}')
if not dda_ok:
    fail += 1

reg_calls = seed_body.count('register_sign_obj(')
clr_copy = ('g_signCopyObj = 0;' in reg_body) and (reg_body.find('g_signCopyObj = 0;') < reg_body.find('sign_register_call('))
seed_reg_ok = (reg_calls >= 2 and clr_copy)
print(f'  peer_sign_seed_check register_sign_obj calls={reg_calls} (expect >=2), clear copyObj before register={clr_copy} -> {"OK" if seed_reg_ok else "BAD"}')
if not seed_reg_ok:
    fail += 1

xd_m = re.search(r'XSessionDelete\([^)]*\)\s*\{(.*?)\n\}', src, re.S)
xd_ok = bool(xd_m) and ('reset_summon_state();' in xd_m.group(1))
print(f'  XSessionDelete calls reset_summon_state(): {"OK" if xd_ok else "BAD"}')
if not xd_ok:
    fail += 1

print('--- 14) B2c-136 EMEVD Event 0 1003[5] MP fog-wall hook verification ---')
o = fn.va2off(0x00BDC7A0)
exp_pro = bytes([0x83, 0xEC, 0x1C, 0xD9, 0xEE])
got_pro = fn.data[o:o + 5]
off_acc = 0
rel_bad = False
for ins in fn.md.disasm(fn.data[o:o + 16], 0x00BDC7A0):
    if off_acc < 5:
        b0 = fn.data[fn.va2off(ins.address)]
        b1 = fn.data[fn.va2off(ins.address) + 1] if ins.size > 1 else 0
        if b0 in rel_opcodes or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
            rel_bad = True
        off_acc += ins.size
    else:
        break
got_ret = fn.data[fn.va2off(0x00BDC80B):fn.va2off(0x00BDC80B) + 1]
got_call = fn.data[fn.va2off(0x00BEB0E2):fn.va2off(0x00BEB0E2) + 5]
exp_call = bytes([0xE8, 0xB9, 0x16, 0xFF, 0xFF])
b136_data_ok = (got_pro == exp_pro and off_acc == 5 and not rel_bad and got_ret == b'\xC3' and got_call == exp_call)
print(f'  DATA.exe 0x00BDC7A0 pro={got_pro.hex(" ").upper()} bnd={off_acc} rel_bad={rel_bad} ret={got_ret.hex(" ").upper()} call={got_call.hex(" ").upper()} -> {"OK" if b136_data_ok else "BAD"}')
if not b136_data_ok:
    fail += 1

sup_body = get_func_body('coopBDC7A0_should_suppress')
sup_ok = (bool(sup_body) and '0x00BEB0E7' in sup_body and '(stateByte & 0xFF) != 1' in sup_body
          and 'evId != 0' in sup_body and 'b == 2005 && ix == 3' in sup_body)
hook_m = re.search(r'__declspec\(naked\)\s+static void coopBDC7A0_hook\(\)\s*\{(.*?)\n\}', src, re.S)
hook_code = re.sub(r'//.*', '', hook_m.group(1)) if hook_m else ''
hook_ok = bool(hook_m) and ('jmp dword ptr [g_bdc7aTramp]' in hook_code) and ('call dword ptr [' not in hook_code)
inst_ok = (len(parts) == 2 and '0x00BDC7A0' in parts[0] and 'COOPBDC7A0' in parts[0])
print(f'  coopBDC7A0_should_suppress={sup_ok} hook_tail_jmp={hook_ok} installed_before_diag_gate={inst_ok} -> {"OK" if (sup_ok and hook_ok and inst_ok) else "BAD"}')
if not (sup_ok and hook_ok and inst_ok):
    fail += 1

print('--- 15) B2c-137 0x004854A0 ESI calling-convention fix ---')
got_485 = fn.data[fn.va2off(0x004854A0):fn.va2off(0x004854A0) + 4]
got_485_ret = fn.data[fn.va2off(0x00485517):fn.va2off(0x00485517) + 1]
no_old_cast = '(__thiscall *)(DWORD))0x4854A0' not in src
ctor_m = re.search(r'__declspec\(naked\)\s+static void sign_obj_ctor_call\(DWORD obj\)\s*\{(.*?)\n\}', src, re.S)
ctor_ok = bool(ctor_m) and ('mov esi, dword ptr [esp + 0x14]' in ctor_m.group(1)) and ('0x004854A0' in ctor_m.group(1))
seed_ctor_ok = 'sign_obj_ctor_call(obj);' in seed_body
b137_ok = (got_485 == bytes([0x57, 0x8D, 0x46, 0x08]) and got_485_ret == b'\xC3' and no_old_cast and ctor_ok and seed_ctor_ok)
print(f'  DATA.exe 0x004854A0={got_485.hex(" ").upper()} ret={got_485_ret.hex(" ").upper()} no_old_cast={no_old_cast} ctor_ok={ctor_ok} seed_call={seed_ctor_ok} -> {"OK" if b137_ok else "BAD"}')
if not b137_ok:
    fail += 1

print('--- 16) B2c-138 phantom sound + bonfire unlock + synchronized rest ---')
b138_bytes = [
    (0x01341B2D, bytes([0x01]), 'ECDF50 table[1] sound bank g->c'),
    (0x00E9342C, bytes([0x00]), 'E93320 bt1[0] armor material'),
    (0x00E93448, bytes([0x00]), 'E93320 bt2[0] body material'),
    (0x00D81784, bytes([0xE8, 0x87, 0x1B, 0xFD, 0xFF]), 'D80950 Bonfire IsMultiplayer call'),
    (0x00D8172F, bytes([0xC7, 0x80, 0xCC, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]), 'D8172F respawn write'),
    (0x00FF92B2, bytes([0xC7, 0x80, 0xCC, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]), 'FF92B2 respawn write'),
    (0x00E74440, bytes([0x51, 0x53, 0x56, 0x8B, 0xF0]), 'E74440 regene prologue'),
    (0x00E744B9, bytes([0xC3]), 'E74440 plain ret'),
    (0x00D81635, bytes([0xE8, 0x06, 0x2E, 0x0F, 0x00]), 'D81635 call E74440'),
    (0x00FF929F, bytes([0xE8, 0x9C, 0xB1, 0xE7, 0xFF]), 'FF929F call E74440'),
]
for va, exp, label in b138_bytes:
    got = fn.data[fn.va2off(va):fn.va2off(va) + len(exp)]
    ok = (got == exp)
    print(f'  DATA.exe {label} @0x{va:08X}: {"OK" if ok else "BAD"} (got={got.hex(" ").upper()})')
    if not ok:
        fail += 1

for va, ln, label in [(0x00D8172F, 10, 'D8172F'), (0x00FF92B2, 10, 'FF92B2'), (0x00E74440, 5, 'E74440')]:
    o = fn.va2off(va)
    acc = 0
    rb = False
    for ins in fn.md.disasm(fn.data[o:o + ln + 8], va):
        if acc < ln:
            b0 = fn.data[fn.va2off(ins.address)]
            b1 = fn.data[fn.va2off(ins.address) + 1] if ins.size > 1 else 0
            if b0 in rel_opcodes or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
                rb = True
            acc += ins.size
        else:
            break
    ok = (acc == ln and not rb)
    print(f'  boundary {label} len={ln}: acc={acc} rel_bad={rb} -> {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

sync_body = get_func_body('coop_bonfire_sync_tick')
sync_ok = (bool(sync_body) and 'coop_bonfire_sync_tick(&ts);' in prep_body
           and '0x013DFDE8' in sync_body and '0x7DC' in sync_body
           and 'g_bfPeerSeated' in sync_body and 'bonfire_regene_call(' in sync_body
           and 'wcm + 0x2CC' in sync_body)
hooks_ok = (len(parts) == 2 and all(t in parts[0] for t in ('COOPD8172F', 'COOPFF92B2', 'COOPE74440')))
print(f'  coop_bonfire_sync_tick={sync_ok} hooks_before_diag_gate={hooks_ok} -> {"OK" if (sync_ok and hooks_ok) else "BAD"}')
if not (sync_ok and hooks_ok):
    fail += 1

print('--- 17) B2c-139 zero-config LAN + starter soapstone + asylum/hollow co-op ---')
b139_bytes = [
    (0x00C332E0, bytes([0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8, 0x83, 0xEC, 0x34, 0x8B, 0x4D, 0x0C, 0x53, 0x8B, 0x5D, 0x08]), 'EquipGameData_AddItem prologue'),
    (0x00C3340F, bytes([0xC2, 0x18, 0x00]), 'EquipGameData_AddItem ret 0x18'),
    (0x00D87B80, bytes([0x32, 0xC0, 0x83, 0x3D, 0xB0, 0xFD, 0x3D, 0x01, 0x00, 0x74, 0x29, 0xA1, 0x30, 0xAD, 0x3D, 0x01]), 'HasItemInInventory prologue'),
    (0x00D87BB4, bytes([0xC2, 0x08, 0x00]), 'HasItemInInventory ret 8'),
    (0x00C22400, bytes([0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8, 0x6A, 0xFF, 0x68, 0xB2, 0xD8, 0x08, 0x01, 0x64, 0xA1, 0x00]), 'RepositoryData_FindItem prologue'),
    (0x00C22487, bytes([0xC2, 0x0C, 0x00]), 'RepositoryData_FindItem ret 0xC'),
    (0x00DD9DF9, bytes([0x80, 0xFB, 0x03, 0x75, 0x7D]), 'DD9D60 Hollow White-sign check'),
    (0x00E97387, bytes([0x89, 0x87, 0x84, 0x02, 0x00, 0x00]), 'E97387 PlayerIns playRegion write'),
]
for va, exp, label in b139_bytes:
    got = fn.data[fn.va2off(va):fn.va2off(va) + len(exp)]
    ok = (got == exp)
    print(f'  DATA.exe {label} @0x{va:08X}: {"OK" if ok else "BAD"} (got={got.hex(" ").upper()})')
    if not ok:
        fail += 1

# E97387 instruction boundary (6B, no relative branches)
o = fn.va2off(0x00E97387)
acc = 0
rb = False
for ins in fn.md.disasm(fn.data[o:o + 14], 0x00E97387):
    if acc < 6:
        b0 = fn.data[fn.va2off(ins.address)]
        b1 = fn.data[fn.va2off(ins.address) + 1] if ins.size > 1 else 0
        if b0 in rel_opcodes or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
            rb = True
        acc += ins.size
    else:
        break
e97_bnd_ok = (acc == 6 and not rb)
print(f'  boundary E97387 len=6: acc={acc} rel_bad={rb} -> {"OK" if e97_bnd_ok else "BAD"}')
if not e97_bnd_ok:
    fail += 1

# Source invariants for B2c-139
fill_loc_body = get_func_body('fill_xnaddr_local')
bf_body = get_func_body('coop_bonfire_sync_tick')
xcreate_m = re.search(r'XCreateSocket\([^)]*\)\s*\{(.*?)\n\}', src, re.S)
xcreate_body = xcreate_m.group(1) if xcreate_m else ''
soap_body = get_func_body('coop_starter_soapstone_check')
e97_hook_m = re.search(r'__declspec\(naked\)\s+static void coopE97387_hook\(\)\s*\{(.*?)\n\}', src, re.S)
e97_hook_code = re.sub(r'//.*', '', e97_hook_m.group(1)) if e97_hook_m else ''

checks_139 = [
    ('fill_xnaddr_local has no g_peerIp', bool(fill_loc_body) and ('g_peerIp' not in fill_loc_body)),
    ('coop_bonfire_sync_tick binds INADDR_ANY & xlp_bonfire_port & disable_udp_connreset',
        bool(bf_body) and ('INADDR_ANY' in bf_body) and ('xlp_bonfire_port' in bf_body) and ('disable_udp_connreset' in bf_body)),
    ('XCreateSocket calls disable_udp_connreset', 'disable_udp_connreset' in xcreate_body),
    ('g_injQueue[32]', 'g_injQueue[32][0x1000]' in src),
    ('XlanPkt static_assert(sizeof(XlanPkt) == 48)', 'static_assert(sizeof(XlanPkt) == 48' in src),
    ('resolve_auto_port uses xlivelite_slot_', 'xlivelite_slot_' in get_func_body('resolve_auto_port')),
    ('resolve_auto_identity uses GetComputerNameW', 'GetComputerNameW' in get_func_body('resolve_auto_identity')),
    ('coop_starter_soapstone_check checks D87B80 & C22400 before C332E0',
        bool(soap_body) and (0 <= soap_body.find('0x00D87B80') < soap_body.find('0x00C332E0')) and (0 <= soap_body.find('0x00C22400') < soap_body.find('0x00C332E0'))),
    ('COOPE97387 installed before diag gate & tail-jumps',
        (len(parts) == 2 and 'COOPE97387' in parts[0] and '0x00E97387' in parts[0] and 'jmp dword ptr [g_e97387Tramp]' in e97_hook_code and 'call dword ptr [' not in e97_hook_code)),
    ('no hardcoded inet_addr("127.0.0.1") in type3 dead paths', 'dst.sin_addr.s_addr = inet_addr("127.0.0.1");' not in src),
]
for lbl, ok in checks_139:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

print('--- 18) B2c-140 DLTaggedTextProcessor # char-code crash fix ---')
id_body = get_func_body('resolve_auto_identity')
no_hash_suffix = ('%s#2' not in id_body)
has_under_suffix = ('"%s_%d"' in id_body)
has_rx_san = ('sanitize peer name so DLTaggedTextProcessor' in src) and ("rx.name[ni] = '_';" in src)
has_b140_tag = ('(B2c-145)' in src)
for lbl, ok in [
    ('resolve_auto_identity has no %s#2', no_hash_suffix),
    ('resolve_auto_identity uses %s_2', has_under_suffix),
    ('xlan_thread_proc sanitizes rx.name', has_rx_san),
    ('init log tagged (B2c-141)', has_b140_tag),
]:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

print('--- 19) B2c-141 boss-defeat banish removal + guest bonfire resting ---')
b141_bytes = [
    (0x00D8EE80, bytes([0x8B, 0x44, 0x24, 0x08, 0x8B, 0x54, 0x24, 0x04]), 'CustomLuaCallStart prologue'),
    (0x00D8EE9C, bytes([0xC2, 0x08, 0x00]), 'CustomLuaCallStart ret 8'),
    (0x00D71310, bytes([0x56, 0x8B, 0x35, 0x64, 0xFC, 0x3D, 0x01]), 'TalkCond::Update prologue'),
    (0x00E74A8F, bytes([0xC7, 0x46, 0x70, 0x00, 0x00, 0x00, 0x00]), 'ReverseHollowing chrType write'),
    (0x00C69340, bytes([0x57, 0x8B, 0x3D, 0x00, 0xAD, 0x3D, 0x01]), 'BonfireWarpMenuOpen prologue'),
    (0x00D6EA30, bytes([0x8B, 0x48, 0x10]), 'TalkGetBonfireId prologue'),
    (0x00D6EA8F, bytes([0xC3]), 'TalkGetBonfireId plain ret'),
]
for va, exp, label in b141_bytes:
    got = fn.data[fn.va2off(va):fn.va2off(va) + len(exp)]
    ok = (got == exp)
    print(f'  DATA.exe {label} @0x{va:08X}: {"OK" if ok else "BAD"} (got={got.hex(" ").upper()})')
    if not ok:
        fail += 1

for va, ln, label in [
    (0x00D8EE80, 8, 'D8EE80'),
    (0x00D71310, 7, 'D71310'),
    (0x00E74A8F, 7, 'E74A8F'),
    (0x00C69340, 7, 'C69340'),
]:
    o = fn.va2off(va)
    acc = 0
    rb = False
    for ins in fn.md.disasm(fn.data[o:o + ln + 8], va):
        if acc < ln:
            b0 = fn.data[fn.va2off(ins.address)]
            b1 = fn.data[fn.va2off(ins.address) + 1] if ins.size > 1 else 0
            if b0 in rel_opcodes or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
                rb = True
            acc += ins.size
        else:
            break
    ok = (acc == ln and not rb)
    print(f'  boundary {label} len={ln}: acc={acc} rel_bad={rb} -> {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

def get_naked_code(name):
    m = re.search(r'__declspec\(naked\)\s+static void ' + name + r'\(\)\s*\{(.*?)\n\}', src, re.S)
    return re.sub(r'//.*', '', m.group(1)) if m else ''

d8ee_code = get_naked_code('coopD8EE80_hook')
e74a_code = get_naked_code('coopE74A8F_hook')
c693_code = get_naked_code('coopC69340_hook')
init_m141 = re.search(r'static void ensure_init\(\)\s*\{', src)
init_b141 = ''
if init_m141:
    st = src.find('{', init_m141.start())
    dp = 0
    for idx in range(st, len(src)):
        if src[idx] == '{': dp += 1
        elif src[idx] == '}':
            dp -= 1
            if dp == 0:
                init_b141 = src[st:idx + 1]
                break

checks_141 = [
    ('COOPD8EE80/D71310/E74A8F/C69340 before diag gate',
        len(parts) == 2 and all(t in parts[0] for t in ('COOPD8EE80', 'COOPD71310', 'COOPE74A8F', 'COOPC69340'))),
    ('coopD8EE80_hook tail-jumps & ret 8',
        ('jmp dword ptr [g_d8ee80Tramp]' in d8ee_code) and ('ret 8' in d8ee_code) and ('call dword ptr [' not in d8ee_code)),
    ('coopE74A8F_hook tail-jumps',
        ('jmp dword ptr [g_e74a8fTramp]' in e74a_code) and ('jmp dword ptr [kE74A8FSkip]' in e74a_code)),
    ('coopC69340_hook tail-jumps',
        ('jmp dword ptr [g_c69340Tramp]' in c693_code) and ('call dword ptr [' not in c693_code)),
    ('g_entryGuid initialized in ensure_init()', 'memcpy(g_entryGuid, g_myName, n);' in init_b141),
]
for lbl, ok in checks_141:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

print('--- 20) B2c-142 4-player, WAN, Save-Profile, Voice HUD, Launcher checks ---')
peers_h = open(os.path.join(TOOLS, 'xlive_peers.h'), encoding='utf-8', errors='replace').read()
voice_h = open(os.path.join(TOOLS, 'xlive_voice_hud.h'), encoding='utf-8', errors='replace').read()
launcher_exe = os.path.join(REPO_ROOT, 'launcher', 'DarkSoulsCoop.exe')
b142_bytes = [
    (0x00DDC189, bytes([0xC7, 0x86, 0x64, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]), 'maxWhitePhantoms 2->3'),
    (0x00DDD9B1, bytes([0x83, 0xE0, 0xFA]), 'WhiteSign bitmask FA->FB'),
    (0x00C45F1C, bytes([0x8B, 0x0D, 0x88, 0xAA, 0x3D, 0x01]), 'UpdateNameInput heartbeat'),
    (0x00C39002, bytes([0x8B, 0x0D, 0x88, 0xAA, 0x3D, 0x01]), 'KeyOption heartbeat'),
]
for va, exp, label in b142_bytes:
    got = fn.data[fn.va2off(va):fn.va2off(va) + len(exp)]
    ok = (got == exp)
    print(f'  DATA.exe {label} @0x{va:08X}: {"OK" if ok else "BAD"} (got={got.hex(" ").upper()})')
    if not ok:
        fail += 1

for va, ln, label in [(0x00C45F1C, 6, 'C45F1C'), (0x00C39002, 6, 'C39002')]:
    o = fn.va2off(va)
    acc = 0
    rb = False
    for ins in fn.md.disasm(fn.data[o:o + ln + 8], va):
        if acc < ln:
            b0 = fn.data[fn.va2off(ins.address)]
            b1 = fn.data[fn.va2off(ins.address) + 1] if ins.size > 1 else 0
            if b0 in rel_opcodes or (b0 == 0x0F and 0x80 <= b1 <= 0x8F):
                rb = True
            acc += ins.size
        else:
            break
    ok = (acc == ln and not rb)
    print(f'  boundary {label} len={ln}: acc={acc} rel_bad={rb} -> {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

c45_code = get_naked_code('coopC45F1C_hook')
c39_code = get_naked_code('coopC39002_hook')
checks_142 = [
    ('COOPC45F1C & COOPC39002 before diag gate', len(parts) == 2 and 'COOPC45F1C' in parts[0] and 'COOPC39002' in parts[0]),
    ('COOPC45F1C preserves flags & increments heartbeat', 'pushfd' in c45_code and 'g_textInputHeartbeat' in c45_code and 'popfd' in c45_code),
    ('COOPC39002 preserves flags/EAX & increments heartbeat', 'pushfd' in c39_code and 'g_textInputHeartbeat' in c39_code and 'popfd' in c39_code and 'eax' not in c39_code.lower()),
    ('MAX_PEERS == 3 (4 players total)', 'static const int MAX_PEERS = 3;' in src),
    ('CNG RoomCode crypto (AES-256-GCM + SHA-256)', 'BCRYPT_AES_ALGORITHM' in peers_h and 'xlp_derive_room_keys' in peers_h and 'xlp_gcm_encrypt' in peers_h),
    ('Free STUN + ntfy.sh + XWMX mux', 'stun.cloudflare.com' in peers_h and 'ntfy.sh' in peers_h and '"XWMX"' in peers_h),
    ('WAN socket buffers 256KB + burst 64', '262144' in peers_h and 'burst < 64' in peers_h),
    ('Voice socket buffers 256KB + hybrid LAN/WAN', '262144' in voice_h and 'voice_on_raw_packet' in peers_h),
    ('Save-profile scanner checks DarkSouls/DRAKS0005.sl2', 'DarkSouls' in peers_h and 'DRAKS0005.sl2' in peers_h and 'xlp_find_existing_save_profile' in peers_h),
    ('WASAPI + IMA-ADPCM + Goertzel + D3D9 HUD', 'IAudioCaptureClient' in voice_h and 'voice_analyze_frame' in voice_h and 'D3DPOOL_MANAGED' in voice_h),
    ('XLiveRender/Device/PreTranslateMessage wired', 'voice_hud_render();' in src and 'voice_hud_on_reset_device(' in src and 'voice_hud_pretranslate_msg(' in src),
    ('DarkSoulsCoop.exe built & valid PE', os.path.exists(launcher_exe) and open(launcher_exe, 'rb').read(2) == b'MZ'),
]
for lbl, ok in checks_142:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

print('--- 21) B2c-143 Arabic Mute/Unmute D3D9 toast + Quit Runtime Error fix ---')
xclose_m = re.search(r'XSocketClose\([^)]*\)\s*\{(.*?)\n\}', src, re.S)
xclose_body = xclose_m.group(1) if xclose_m else ''
destroy_body = get_func_body('voice_hud_on_destroy_device') if 'voice_hud_on_destroy_device' in src else ''
if not destroy_body:
    dm = re.search(r'static void voice_hud_on_destroy_device\(\)\s*\{(.*?)\n\}', voice_h, re.S)
    destroy_body = dm.group(1) if dm else ''
checks_143 = [
    ('voice_hud_build_toast_tex present in xlive_voice_hud.h', 'static IDirect3DTexture9 *voice_hud_build_toast_tex(bool muted)' in voice_h),
    ('toast globals present (g_toastTexOn/Muted/StartTick/MutedState)', all(k in voice_h for k in ('g_toastTexOn', 'g_toastTexMuted', 'g_toastStartTick', 'g_toastMutedState'))),
    ('toast textures released in voice_hud_on_destroy_device', 'g_toastTexOn->Release()' in destroy_body and 'g_toastTexMuted->Release()' in destroy_body),
    ('toast uses D3DPOOL_MANAGED and Unicode escapes', 'D3DPOOL_MANAGED' in voice_h and '\\u0627\\u0644\\u0645\\u064A\\u0643\\u0631\\u0648\\u0641\\u0648\\u0646' in voice_h),
    ('XSocketClose clears managed connectEntry on role 6004 ONLY', 'SHUTDOWN-UNARM' in xclose_body and 'if (closedRole == 6004)' in xclose_body and 'retAddr == 0x00B2B290' not in xclose_body),
]
for lbl, ok in checks_143:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

print('--- 22) B2c-144 WAN 2nd-connect & re-summon fixes ---')
checks_144 = [
    ('xlp_handle_signal_line removes clock-skew drop', 'diff < -300 || diff > 300' not in peers_h),
    ('xlp_wan_pub_thread created and joined in xlive_peers.h', 'xlp_wan_pub_thread' in peers_h and 'g_wanPubThread' in peers_h),
    ('WAN keepalive tightened to 8000ms', 'punched[i] ? 8000u : 250u' in peers_h),
    ('PeerSlot tracks lastLanTick for stale-LAN->WAN fallback', 'DWORD       lastLanTick;' in src and 'p.lastLanTick = rxTick;' in src and 'lanFresh' in src),
    ('xlp_peer_on_wan_punch does not bump gen on every XWMX packet', 'if (!lanFresh && (newlyPunched || g_peers[i].route != ROUTE_WAN))' in src),
    ('Persistent summoned-pair dedupe ring prevents zombie re-summon', 'sign_pair_already_summoned' in src and 'sign_pair_mark_summoned' in src),
]
for lbl, ok in checks_144:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

print('--- 23) B2c-145 voice audio & high-res waveform HUD fixes ---')
cap_pos = voice_h.find('GetDefaultAudioEndpoint(eCapture, eConsole')
cap_comm_pos = voice_h.find('GetDefaultAudioEndpoint(eCapture, eCommunications')
ren_pos = voice_h.find('GetDefaultAudioEndpoint(eRender, eConsole')
ren_comm_pos = voice_h.find('GetDefaultAudioEndpoint(eRender, eCommunications')
checks_145 = [
    ('eConsole queried before eCommunications in capture', 0 <= cap_pos < cap_comm_pos),
    ('eConsole queried before eCommunications in render', 0 <= ren_pos < ren_comm_pos),
    ('voice_log_device_name & voice_drain_udp_sock present', 'voice_log_device_name' in voice_h and 'voice_drain_udp_sock' in voice_h),
    ('AUDCLNT_BUFFERFLAGS_SILENT used in voice_render_thread', 'rc->ReleaseBuffer(320, AUDCLNT_BUFFERFLAGS_SILENT);' in voice_h),
    ('128x128 high-res avatar buffer & texture', '128 * 128 * 4' in voice_h and 'CreateTexture(128, 128' in voice_h),
    ('Dramatic radial waveform spikes (23.0f * sharp)', '23.0f * sharp' in voice_h),
]
for lbl, ok in checks_145:
    print(f'  {lbl}: {"OK" if ok else "BAD"}')
    if not ok:
        fail += 1

if '--pe' in sys.argv:
    print('--- 8) built DLL PE export check ---')
    data = open(DLL, 'rb').read()
    sha = hashlib.sha256(data).hexdigest()
    e = struct.unpack_from('<I', data, 0x3c)[0]
    opt = e + 24
    exp_rva = struct.unpack_from('<I', data, opt + 96)[0]
    nsec = struct.unpack_from('<H', data, e + 6)[0]
    optsz = struct.unpack_from('<H', data, e + 20)[0]
    off = e + 24 + optsz
    secs = []
    for _ in range(nsec):
        vsz, va, rsz, rp = struct.unpack_from('<IIII', data, off + 8)
        secs.append((va, max(vsz, rsz), rp))
        off += 40
    def r2o(r):
        for va, sz, rp in secs:
            if va <= r < va + sz:
                return rp + (r - va)
        raise RuntimeError(f'rva {r:x} outside sections')
    eo = r2o(exp_rva)
    nfuncs, nnames = struct.unpack_from('<II', data, eo + 20)
    print(f'  DLL size={len(data)} sha256={sha.upper()}')
    print(f'  exports: functions={nfuncs} (ordinal span) names={nnames} (expect names=182)')
    if nnames != 182:
        fail += 1

print('VERIFY145 RESULT:', 'PASS' if fail == 0 else f'FAIL ({fail})')
sys.exit(0 if fail == 0 else 1)
