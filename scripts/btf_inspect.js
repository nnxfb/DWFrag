#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal BTF parser to dump struct member offsets from a kernel BTF blob.
// Usage: node btf_inspect.js <vmlinux.btf> [struct names...]
'use strict';
const fs = require('fs');

const KINDS = ['UNKN','INT','PTR','ARRAY','STRUCT','UNION','ENUM','FWD','TYPEDEF','VOLATILE','CONST','RESTRICT','FUNC','FUNC_PROTO','VAR','DATASEC','FLOAT','DECL_TAG','TYPE_TAG','ENUM64'];

function parseBTF(file) {
  const b = fs.readFileSync(file);
  const magic = b.readUInt16LE(0);
  if (magic !== 0xeb9f) throw new Error('bad BTF magic 0x' + magic.toString(16));
  const version = b[2], flags = b[3], hdrLen = b.readUInt32LE(4);
  const typeOff = b.readUInt32LE(8), typeLen = b.readUInt32LE(12);
  const strOff = b.readUInt32LE(16), strLen = b.readUInt32LE(20);
  const typesStart = hdrLen + typeOff;
  const typesEnd = typesStart + typeLen;
  const strs = b.subarray(hdrLen + strOff, hdrLen + strOff + strLen);
  const str = off => { if (off >= strs.length) return '?'; let e = off; while (e < strs.length && strs[e] !== 0) e++; return strs.subarray(off, e).toString('utf8'); };
  const types = [null]; // 1-based
  let p = typesStart;
  while (p < typesEnd) {
    const nameOff = b.readUInt32LE(p);
    const info = b.readUInt32LE(p + 4);
    const sizeType = b.readUInt32LE(p + 8);
    p += 12;
    const vlen = info & 0xffff;
    const kind = (info >>> 24) & 0x1f;
    const kindFlag = (info >>> 31) & 1;
    const t = { id: types.length, name: str(nameOff), kind, kindName: KINDS[kind] || ('K' + kind), vlen, kindFlag, sizeType, members: [] };
    switch (kind) {
      case 1: t.intData = b.readUInt32LE(p); p += 4; break; // INT
      case 3: { // ARRAY
        t.array = { type: b.readUInt32LE(p), indexType: b.readUInt32LE(p + 4), nelems: b.readUInt32LE(p + 8) }; p += 12; break;
      }
      case 4: case 5: { // STRUCT / UNION
        for (let i = 0; i < vlen; i++) {
          const mNameOff = b.readUInt32LE(p), mType = b.readUInt32LE(p + 4), mOff = b.readUInt32LE(p + 8);
          p += 12;
          let bitOff, bitSize = 0;
          if (kindFlag) { bitOff = mOff & 0xffffff; bitSize = mOff >>> 24; } else { bitOff = mOff; }
          t.members.push({ name: str(mNameOff), type: mType, bitOff, bitSize });
        }
        break;
      }
      case 6: p += vlen * 8; break; // ENUM
      case 13: p += vlen * 8; break; // FUNC_PROTO
      case 14: t.varLinkage = b.readUInt32LE(p); p += 4; break; // VAR
      case 15: p += vlen * 12; break; // DATASEC
      case 17: t.componentIdx = b.readUInt32LE(p); p += 4; break; // DECL_TAG
      case 19: p += vlen * 12; break; // ENUM64
      default: break; // PTR, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FLOAT, TYPE_TAG: no extra
    }
    types.push(t);
  }
  return { b, types, str };
}

function resolve(types, id) {
  let seen = new Set();
  while (id && !seen.has(id)) {
    seen.add(id);
    const t = types[id];
    if (!t) return null;
    if (t.kind === 8 || t.kind === 9 || t.kind === 10 || t.kind === 11 || t.kind === 18) { id = t.sizeType; continue; }
    return t;
  }
  return types[id] || null;
}

const TARGET_FIELDS = {
  task_struct: ['prio','normal_prio','sched_task_group','pi_lock','pi_waiters','pi_top_task','pi_blocked_on','pid','tgid','atomic_flags','real_cred','cred','comm','tasks','seccomp'],
  cred: ['usage','uid','gid','securebits','cap_inheritable','cap_permitted','cap_effective','cap_bset','cap_ambient','user','user_ns','ucounts','group_info','security'],
  selinux_state: ['enforcing','checkreqprot','initialized'],
  rt_mutex_waiter: ['tree','pi_tree','tree_entry','pi_tree_entry','task','lock','wake_state','prio','deadline','ww_ctx'],
  mm_struct: [],
};

function main() {
  const file = process.argv[2];
  const want = process.argv.slice(3);
  const { types, str } = parseBTF(file);
  console.log(`types=${types.length - 1}`);
  const names = want.length ? want : Object.keys(TARGET_FIELDS);
  for (const name of names) {
    const matches = types.filter(t => t && (t.kind === 4 || t.kind === 5) && t.name === name);
    if (!matches.length) {
      // try typedef/any type name
      const alt = types.filter(t => t && t.name === name);
      if (!alt.length) { console.log(`== ${name}: NOT FOUND`); continue; }
      for (const t of alt) console.log(`== ${name}: kind=${t.kindName} vlen=${t.vlen} size/type=${t.sizeType}`);
      continue;
    }
    for (const t of matches) {
      console.log(`== ${t.kindName} ${name} (id=${t.id}) size=0x${t.sizeType.toString(16)} (${t.sizeType}) vlen=${t.vlen} kindFlag=${t.kindFlag}`);
      if (want.length && !TARGET_FIELDS[name]) {
        // print all members when explicitly requested
      }
      for (const m of t.members) {
        if (TARGET_FIELDS[name] && TARGET_FIELDS[name].length && !TARGET_FIELDS[name].includes(m.name)) continue;
        const rt = resolve(types, m.type);
        console.log(`  +0x${(m.bitOff / 8).toString(16)} (${m.bitOff / 8}) ${m.name || '<anon>'} : typeId=${m.type} ${rt ? rt.kindName + ' ' + rt.name : '?'}${m.bitSize ? ' bitSize=' + m.bitSize : ''}`);
      }
      if (name === 'cred') {
        console.log('  -- pointer members (for cred refs) --');
        for (const m of t.members) {
          const rt = resolve(types, m.type);
          if (rt && rt.kind === 2) console.log(`  +0x${(m.bitOff / 8).toString(16)} ${m.name} -> ${rt.kindName} ${rt.name}`);
        }
      }
    }
  }
}
main();
