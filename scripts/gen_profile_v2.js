#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Generate an LSPrivilege / GhostLock wire-v2 binary profile from a JSON config.
// Mirrors profile-core NativeProfileDocument.toBinary() + ProfileResolver.nativeValue().
// Usage: node gen_profile_v2.js <config.json> <out.bin>
'use strict';
const fs = require('fs');

const ROUTES = { tcp_zerocopy: 1, select_stack: 2, multicast_waiter: 3 };

const DEFAULTS = {
  execution: {
    recommended_cpus: { main: 0, consumer: 1 },
    heap: { prepare_max_attempts: 4, prepare_timeout_ms: 240000, kernelsnitch_timeout_ms: 60000 },
    race: { route_wait_ms: 1000, route_done_timeout_ms: 300000, setup_settle_us: 50000, state_poll_interval_us: 1000 },
    stages: {
      w1_attempts: 15, w1_settle_us: 100000, w1_scratch_repair_attempts: 3,
      w2_attempts: 15, w2_settle_us: 100000, w3_chain_rounds: 3, w3_attempts: 6, w3_settle_us: 50000,
    },
    handoff: {
      pre_dispatch_settle_ms: 2000, module_poll_attempts: 30, module_poll_interval_ms: 100,
      enforce_poll_attempts: 200, enforce_poll_interval_ms: 100,
    },
    routes: {
      select_stack: { enter_delay_us: 50000, timeout_us: 200000, consumer_max_calls: 1, consumer_burst_calls: 1 },
      tcp_zerocopy: { attempts: 2000, arm_sequence: 16, post_receive_hold_iterations: 20000 },
    },
  },
};

function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function deepMerge(a, b) {
  if (!isObj(a)) return b;
  if (!isObj(b)) return a;
  const out = { ...a };
  for (const k of Object.keys(b)) out[k] = k in out ? deepMerge(out[k], b[k]) : b[k];
  return out;
}
function u64(v) { return typeof v === 'bigint' ? v : BigInt(v); }
function parseKernelAddressMode(v) {
  if (typeof v === 'string') {
    const modes = { direct_map: 0, image_text: 1 };
    if (Object.prototype.hasOwnProperty.call(modes, v)) return BigInt(modes[v]);
    if (/^[0-9]+$/.test(v)) {
      const n = Number(v);
      if (n === 0 || n === 1) return BigInt(n);
    }
    throw new Error(`unknown kernel_address_mode: ${v}`);
  }
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > 1) {
    throw new Error(`invalid kernel_address_mode: ${v}`);
  }
  return BigInt(n);
}
function writeLE(buf, off, value, width) {
  let v = BigInt(value);
  const mask = (1n << BigInt(width * 8)) - 1n;
  v &= mask; // two's complement for negative values
  for (let i = 0; i < width; i++) { buf[off + i] = Number((v >> BigInt(8 * i)) & 0xffn); }
}
function get(obj, path) {
  let cur = obj;
  for (const k of path.split('.')) {
    if (!isObj(cur) || !(k in cur)) return undefined;
    cur = cur[k];
  }
  return cur;
}

function main() {
  const [cfgPath, outPath] = process.argv.slice(2);
  if (!cfgPath || !outPath) { console.error('usage: node gen_profile_v2.js <config.json> <out.bin>'); process.exit(2); }
  const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const routeName = cfg.route_name || Object.keys(cfg.route || {})[0];
  const routeWire = ROUTES[routeName];
  if (!routeWire) throw new Error('missing/unknown route');
  const fallbackTo = (cfg.fallback && cfg.fallback.to) || cfg.fallback_to || 'none';
  const fallbackWire = fallbackTo === 'none' ? 0 : (ROUTES[fallbackTo] || 0);
  if (fallbackTo !== 'none' && !ROUTES[fallbackTo]) throw new Error('unknown fallback route');

  const exec = deepMerge(DEFAULTS.execution, cfg.execution || {});
  // ProfileResolver.nativeValue: recommended_cpus.main/consumer prefer execution.selected_cpus.*
  const recMainRaw = get(exec, 'selected_cpus.main') ?? get(exec, 'recommended_cpus.main');
  const recConsRaw = get(exec, 'selected_cpus.consumer') ?? get(exec, 'recommended_cpus.consumer');
  const val = k => u64(k === undefined || k === null ? 0 : k);

  const sections = [];
  const add = (name, entries) => { if (entries.length) sections.push({ name, entries }); };

  add('meta', [
    ['kernel_major', val(cfg.kernel_major)],
    ['recommend_shizuku', val(cfg.recommend_shizuku)],
    ['fallback_route', BigInt(fallbackWire)],
    ['safe_mode', val(0)],
  ]);

  const TASK_KEYS = ['prio','normal_prio','sched_task_group','pi_lock','pi_waiters','pi_top_task','pi_blocked_on','pid','tgid','atomic_flags','real_cred','cred','comm','tasks','seccomp'];
  add('task_struct', TASK_KEYS.map(k => [k, val(get(cfg, 'task_struct.' + k))]));

  const CRED_KEYS = ['copy_size','usage_offset','usage_value','caps_offset','caps_count','caps_value','ref_count','ref0_offset','ref1_offset','ref2_offset','ref3_offset','ref0_image','ref1_image','ref2_image','ref3_image'];
  add('cred', CRED_KEYS.map(k => [k, val(get(cfg, 'cred.' + k))]));

  const OFF_KEYS = ['init_task','init_cred','empty_zero_page','root_task_group','selinux_enforcing','selinux_blob_sizes','security_hook_heads','slide_nfulnl_logger','slide_loggers_0_1','slide_boot_id'];
  add('offset', OFF_KEYS.map(k => [k, val(get(cfg, 'offset.' + k))]));

  // kernel section: only present optionals
  const kEntries = [];
  const kam = cfg.kernel_address_mode;
  if (kam !== undefined && kam !== null) {
    kEntries.push(['kernel_address_mode', parseKernelAddressMode(kam)]);
  }
  const kpl = cfg.kernel_phys_load;
  const kpo = cfg.kernel_phys_offset;
  if (kpl !== undefined && kpl !== null) kEntries.push(['kernel_phys_load', val(kpl)]);
  if (kpo !== undefined && kpo !== null) kEntries.push(['kernel_phys_offset', val(kpo)]);
  // compact_waiter: route branch first (multicast_waiter.compact_waiter), then fallback branch, then top-level
  let compact = get(cfg, `route.${routeName}.compact_waiter`);
  if (compact === undefined && fallbackTo !== 'none') compact = get(cfg, `fallback.route.${fallbackTo}.compact_waiter`);
  if (compact === undefined) compact = cfg.compact_waiter;
  if (compact !== undefined && compact !== null) kEntries.push(['compact_waiter', val(compact)]);
  const ksn = cfg.kernelsnitch || {};
  if (ksn.collisions !== undefined && ksn.collisions !== null) kEntries.push(['kernelsnitch_collisions', val(ksn.collisions)]);
  if (ksn.mm_struct_sz !== undefined && ksn.mm_struct_sz !== null) kEntries.push(['mm_struct_sz', val(ksn.mm_struct_sz)]);
  add('kernel', kEntries);

  add('execution.recommended_cpus', [
    ['main', val(recMainRaw)], ['consumer', val(recConsRaw)],
  ]);
  add('execution.heap', [
    ['prepare_max_attempts', val(get(exec, 'heap.prepare_max_attempts'))],
    ['prepare_timeout_ms', val(get(exec, 'heap.prepare_timeout_ms'))],
    ['kernelsnitch_timeout_ms', val(get(exec, 'heap.kernelsnitch_timeout_ms'))],
  ]);
  add('execution.race', [
    ['route_wait_ms', val(get(exec, 'race.route_wait_ms'))],
    ['route_done_timeout_ms', val(get(exec, 'race.route_done_timeout_ms'))],
    ['setup_settle_us', val(get(exec, 'race.setup_settle_us'))],
    ['state_poll_interval_us', val(get(exec, 'race.state_poll_interval_us'))],
  ]);
  add('execution.stages', [
    ['w1_attempts', val(get(exec, 'stages.w1_attempts'))],
    ['w1_settle_us', val(get(exec, 'stages.w1_settle_us'))],
    ['w1_scratch_repair_attempts', val(get(exec, 'stages.w1_scratch_repair_attempts'))],
    ['w2_attempts', val(get(exec, 'stages.w2_attempts'))],
    ['w2_settle_us', val(get(exec, 'stages.w2_settle_us'))],
    ['w3_chain_rounds', val(get(exec, 'stages.w3_chain_rounds'))],
    ['w3_attempts', val(get(exec, 'stages.w3_attempts'))],
    ['w3_settle_us', val(get(exec, 'stages.w3_settle_us'))],
  ]);
  add('execution.handoff', [
    ['pre_dispatch_settle_ms', val(get(exec, 'handoff.pre_dispatch_settle_ms'))],
    ['module_poll_attempts', val(get(exec, 'handoff.module_poll_attempts'))],
    ['module_poll_interval_ms', val(get(exec, 'handoff.module_poll_interval_ms'))],
    ['enforce_poll_attempts', val(get(exec, 'handoff.enforce_poll_attempts'))],
    ['enforce_poll_interval_ms', val(get(exec, 'handoff.enforce_poll_interval_ms'))],
  ]);
  add('execution.consumer', [
    ['max_calls', val(get(exec, 'routes.select_stack.consumer_max_calls'))],
    ['burst_calls', val(get(exec, 'routes.select_stack.consumer_burst_calls'))],
  ]);

  // active route section only
  const rc = (cfg.route && cfg.route[routeName]) || {};
  let rEntries = [];
  if (routeName === 'multicast_waiter') {
    for (const k of ['waiter_off', 'buffer_size', 'task_offset', 'lock_offset']) {
      if (rc[k] !== undefined && rc[k] !== null) rEntries.push([k, val(rc[k])]);
    }
  } else if (routeName === 'select_stack') {
    // value(waiter_shift) resolves route.select_stack.waiter_shift first; compact_waiter goes to kernel.
    if (rc.waiter_shift !== undefined && rc.waiter_shift !== null) rEntries.push(['waiter_shift', val(rc.waiter_shift)]);
    let sc = rc.compact_waiter ?? compact;
    if (sc !== undefined && sc !== null) rEntries.push(['compact_waiter', val(sc)]);
    for (const k of ['enter_delay_us', 'timeout_us']) {
      const v = get(exec, `routes.select_stack.${k}`);
      if (v !== undefined && v !== null) rEntries.push([k, val(v)]);
    }
  } else if (routeName === 'tcp_zerocopy') {
    for (const k of ['attempts', 'arm_sequence', 'post_receive_hold_iterations']) {
      const v = get(exec, `routes.tcp_zerocopy.${k}`);
      rEntries.push([k, val(v)]);
    }
  }
  add('route.' + routeName, rEntries);

  const releaseBytes = Buffer.from(cfg.release, 'utf8');
  if (releaseBytes.length > 0xffff) throw new Error('release too long');
  let total = 16 + releaseBytes.length + 2;
  for (const s of sections) {
    total += 1 + Buffer.byteLength(s.name) + 4;
    for (const [k] of s.entries) total += 1 + Buffer.byteLength(k) + 8;
  }
  const buf = Buffer.alloc(total);
  let p = 0;
  writeLE(buf, p, 0x0D000721, 4); p += 4;
  writeLE(buf, p, 2, 2); p += 2;
  writeLE(buf, p, (cfg.components && cfg.components.frontend) || 1, 2); p += 2;
  writeLE(buf, p, (cfg.components && cfg.components.backend) || 1, 2); p += 2;
  writeLE(buf, p, routeWire, 2); p += 2;
  writeLE(buf, p, releaseBytes.length, 2); p += 2;
  writeLE(buf, p, 0, 2); p += 2; // reserved
  releaseBytes.copy(buf, p); p += releaseBytes.length;
  writeLE(buf, p, sections.length, 2); p += 2;
  for (const s of sections) {
    const nb = Buffer.from(s.name, 'utf8');
    buf[p++] = nb.length; nb.copy(buf, p); p += nb.length;
    writeLE(buf, p, s.entries.length, 4); p += 4;
    for (const [k, v] of s.entries) {
      const kb = Buffer.from(k, 'utf8');
      buf[p++] = kb.length; kb.copy(buf, p); p += kb.length;
      writeLE(buf, p, v, 8); p += 8;
    }
  }
  if (p !== total) throw new Error(`size mismatch ${p} != ${total}`);
  fs.writeFileSync(outPath, buf);
  console.log(`wrote ${outPath} (${buf.length} bytes), route=${routeName}(${routeWire}) fallback=${fallbackTo}(${fallbackWire}) release=${cfg.release}`);
  for (const s of sections) console.log(`  ${s.name}: ${s.entries.map(([k, v]) => `${k}=${v}`).join(', ')}`);
}
main();
