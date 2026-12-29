#!/usr/bin/env node
/* SPDX-License-Identifier: Apache-2.0
 * test_wo_p2_03_anco_planb_ts.mjs - Node v26 executable unit, layout, IME, routing
 * & interactive flow test suite for DijunControl AnCo Plan B tab (WO-P2-03).
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { registerHooks } from "node:module";

const ETS_DIR = path.resolve(process.argv[2] || "");
assert.ok(ETS_DIR && fs.existsSync(ETS_DIR), "Usage: node test_wo_p2_03_anco_planb_ts.mjs <ets_dir>");

const mockEnv = {
  preparedAt: 0,
  paramVal: "0",
  cacheReadyParam: "1",
  gmsModeParamVal: "off",
  miteePayParamVal: "0",
  privacyVerParam: "",
  presetVerParam: "",
  privacyEnableParam: "",
  privacyStatusParam: "",
  restartDeviceParam: "false",
  batteryState: {
    chargeLimit: 100,
    normalBypassEnable: false,
    bypass80: false,
    ppsUnlock: true,
    powerCapW: 90,
    gameBypassEnable: false,
    gameBypassSocMin: 80
  },
  batteryCalls: [],
  paramThrows: false,
  fusionEnabled: false,
  fusionCalls: [],
  fusionRunningStatus: 1,
  fusionEnvState: 0,
  fusionPrivacyRecord: null,
  fusionSetPrivacyRc: 0,
  fusionPersistPrivacy: true,
  fusionPrepareRc: 0,
  fusionStartRc: 0,
  fusionStopRc: 0,
  fusionOverrides: null,
  pickerUris: ["/storage/Users/currentUser/Download/picked_app.apk"],
  pickerCancel: false,
  pasteboardText: "",
  routerCalls: [],
  nativeCalls: [],
  eventLog: [],
  namedRouteFactories: new Map(),
  containerRunning: true,
  stickContainerRunning: false,
  containerPid: 5120,
  containerId: "rgm_hmos_cid",
  customStatusJson: null,
  statusJson: JSON.stringify({
    ok: true,
    source: "direct",
    autoFreeze: true,
    nativeStatusState: "ok",
    freezerStatusState: "ok",
    gmsOverlayStatusState: "ok",
    nativeStatus: {
      ok: true, action: "start", err: "", running: true, container_alive: true, frozen: false,
      boot_completed: true, config_cache_synced: true, config_cache_state: "synced",
      isulad_running: true, s3_sync_prepared: true, s4_mitee_sock_ready: false,
      ondemand_sa_quiescing: false, fusion_ctl_ret: 0, container_status: "RUNNING",
      container_id: "rgm_hmos_cid", container_pid: 5120, ro_part_mounted: true,
      vendor_spec_mounted: true, binderfs_mounted: true, ledger_mount_count: 14,
      freezer_kind: "cgroupv1", cgroup_dir: "/sys/fs/cgroup/freezer/anco_hmos",
      thaw_lease_active: true, thaw_lease_rem_ms: 4200, broker_running: true,
      brokers_declared: 40, param_prestart: "1", param_state: "running",
      p06_runtime_dir_state: "ok", isula_var_link_state: "ok_symlink"
    },
    freezerStatus: {
      version: "1.0.0-wo-p1-04", state: "FROZEN", screen: "OFF",
      container_enabled: true, foreground: false,
      rekernel_single_consumer_respected: true, freezer_backend: "cgroupv1",
      frozen_confirmed: true, proc_count: 22, freeze_count: 5, thaw_count: 4,
      freeze_rollback_count: 0, last_thaw_latency_us: 1750, last_thaw_under_5ms: true,
      wakelock_audit: { deep_sleep_blocked: false, host_locks_untouched: true, active_blocker_count: 0 }
    },
    gmsOverlayStatus: {
      schema: "dijun.anco.opt1.s3.status.v1",
      mode: "off",
      active: false,
      format: "none",
      active_version: "",
      mount_count: 0,
      resident_daemons: 0,
      base_partition_dirty: false,
      restart_required: false,
      rollback_clean: true,
      host_mountinfo_leaked: false,
      fail_closed: {
        hardware_attestation_spoofed: false,
        strongbox_spoofed: false,
        keybox_injected: false,
        tee_untouched: true,
        drm_hdcp_untouched: true,
        camera_daemon_untouched: true
      },
      packages: {
        microg: { present: true, ready: true, format: "tree", version: "0.3.6-stub", file_count: 2, error: "" },
        gms: { present: true, ready: true, format: "tree", version: "16.0-stub", file_count: 2, error: "" }
      },
      last_action: "probe",
      last_error: ""
    }
  }),
  installedApps: [
    { package: "com.example.demo", label: "演示应用", mainActivity: ".Main", versionName: "1.0" },
    { package: "org.fdroid.fdroid", label: "F-Droid", mainActivity: ".Main", versionName: "1.20" }
  ],
  denyControl: false,
};

globalThis.__mockAnCoNative = {
  getStateJson() {
    return JSON.stringify({
      perfMode: 1, refreshMode: 0, gpuMode: 0, aod5s: true, forceAodOff: false,
      dt2w: true, gameTouch: false, edgeLevel: 2,
      chargeLimit: mockEnv.batteryState.chargeLimit,
      normalBypassEnable: mockEnv.batteryState.normalBypassEnable,
      bypass80: mockEnv.batteryState.bypass80,
      ppsUnlock: mockEnv.batteryState.ppsUnlock,
      powerCapW: mockEnv.batteryState.powerCapW,
      gameBypassEnable: mockEnv.batteryState.gameBypassEnable,
      gameBypassSocMin: mockEnv.batteryState.gameBypassSocMin,
      nightGuard: true, reverse10w: false,
      battPct: 80, battTempDeciC: 300, battHealthPct: 99, guardOnline: true,
      bypassArmedLive: false, bypassActiveLive: false, chargeEnableLive: true,
      smartChgHex: "0x00000000", hapPreset: 0, tapPct: 52, kbdPct: 46, ringPct: 58,
      clabDms: 60, f0TrimHz: 0, vocal200: false, spatialAudio: true, usbDacBp: false,
      torchGear: 0, torchMa: 0, fpBlind: true, stealthOn: true, purityMask: 63,
      hotspotBand: 0, callerId: true, callRec: false, offlineNlp: false,
      legacyGnssNlpOrphan: false, esimWakeSeq: 0, ancoFreeze: true, emergSwap: false,
      wirelessCast: false, usbEjectSeq: 0, usbHdc: false, wirelessDebug: false,
      usbNcm: false, rebootTarget: 0
    });
  },
  getLastError() { return ""; },
  getRomVersion() { return "HarmonyOS-NEXT-7.0-dijun-r3p3"; },
  setBattery(limit, normalBypass, ppsUnlock, powerCapW, _ng, _r10, gameBypass, gameSoc) {
    mockEnv.batteryCalls.push({ limit, normalBypass, ppsUnlock, powerCapW, gameBypass, gameSoc });
    mockEnv.batteryState.chargeLimit = Number(limit);
    mockEnv.batteryState.normalBypassEnable = Boolean(normalBypass);
    mockEnv.batteryState.bypass80 = Boolean(normalBypass);
    mockEnv.batteryState.ppsUnlock = Boolean(ppsUnlock);
    mockEnv.batteryState.powerCapW = Number(powerCapW);
    mockEnv.batteryState.gameBypassEnable = Boolean(gameBypass);
    mockEnv.batteryState.gameBypassSocMin = Number(gameSoc);
    return true;
  },
  async ancoGetStatusAsync() {
    mockEnv.nativeCalls.push({ fn: "ancoGetStatusAsync" });
    mockEnv.eventLog.push("native:ancoGetStatusAsync");
    if (mockEnv.customStatusJson !== null) return mockEnv.customStatusJson;
    try {
      const obj = JSON.parse(mockEnv.statusJson);
      if (obj && obj.nativeStatus) {
        const baseStamp = mockEnv.preparedAt || 1;
        obj.nativeStatusMtimeMs = (mockEnv.paramVal === "0" && baseStamp >= Date.now())
          ? Math.max(1, Date.now() - 5)
          : baseStamp;
        obj.nativeStatus.running = mockEnv.containerRunning;
        if (!mockEnv.containerRunning) {
          Object.assign(obj.nativeStatus, { action: mockEnv.preparedAt ? "sync_config_cache" : "stop",
            container_alive: false, boot_completed: false, container_status: "STOPPED", param_state: "stopped" });
        }
        obj.nativeStatus.container_pid = mockEnv.containerPid;
        obj.nativeStatus.container_id = mockEnv.containerId;
        obj.nativeStatus.s4_mitee_sock_ready = mockEnv.miteePayParamVal === "1";
      }
      return JSON.stringify(obj);
    } catch (_e) {
      return mockEnv.statusJson;
    }
  },
  async ancoControlAsync(action) {
    mockEnv.nativeCalls.push({ fn: "ancoControlAsync", action });
    mockEnv.eventLog.push("native:ancoControlAsync:" + action);
    if (mockEnv.denyControl) return JSON.stringify({ ok: false, code: -13, error: "denied_mock" });
    if (action === "enable") {
      mockEnv.paramVal = "1";
      mockEnv.containerRunning = true;
    }
    if (action === "disable") {
      mockEnv.paramVal = "0";
      if (!mockEnv.stickContainerRunning) mockEnv.containerRunning = false;
    }
    if (action === "mitee_pay_enable") mockEnv.miteePayParamVal = "1";
    if (action === "mitee_pay_disable") mockEnv.miteePayParamVal = "0";
    if (action === "gms_off" || action === "gms_rollback") mockEnv.gmsModeParamVal = "off";
    if (action === "gms_microg") mockEnv.gmsModeParamVal = "microg";
    if (action === "gms_gms") mockEnv.gmsModeParamVal = "gms";
    if (action === "restart") {
      const prevPid = mockEnv.containerPid;
      const prevCid = mockEnv.containerId;
      mockEnv.containerPid += 1;
      mockEnv.containerId = prevCid + "_r" + String(mockEnv.containerPid);
      return JSON.stringify({
        ok: true, code: 0, action, via: "init_param_restart",
        restartSubmitted: true, newInstanceConfirmed: false,
        previousContainerId: prevCid, previousPid: prevPid, previousInstanceGen: 0,
        detail: "OK:restart_submitted"
      });
    }
    return JSON.stringify({ ok: true, code: 0, action, via: "freezer_uds", detail: "OK:" + action });
  },
  async ancoInstallApkAsync(p) {
    mockEnv.nativeCalls.push({ fn: "ancoInstallApkAsync", path: p });
    if (p.includes("corrupt")) return JSON.stringify({ ok: false, code: -74, message: "ZIP/APK 魔数损坏" });
    return JSON.stringify({
      ok: true, code: 0,
      message: "INSTALL_OK kind=5 id=com.demo.mock pms=1 unfrozen=0 freezer_lease=0 container_running=1 rec_written=1 cleaned=1 bms_sync=pending_bms_sync sa66816=0 warnings=0",
      installDetail: {
        freezerUnfrozen: false, freezerLeaseAcquired: false, containerRunning: true,
        pmsInstalled: true, installedRecordWritten: true, stagingCleaned: true,
        bmsSyncState: "pending_bms_sync", sa66816Synced: false, hasWarnings: false, cleanupError: ""
      }
    });
  },
  async ancoUninstallApkAsync(pkg) {
    mockEnv.nativeCalls.push({ fn: "ancoUninstallApkAsync", pkg });
    mockEnv.installedApps = mockEnv.installedApps.filter((a) => a.package !== pkg);
    return JSON.stringify({ ok: true, action: "uninstall", package: pkg, message: "已卸载 " + pkg });
  },
  async ancoListApksAsync() {
    mockEnv.nativeCalls.push({ fn: "ancoListApksAsync" });
    return JSON.stringify({ ok: true, count: mockEnv.installedApps.length, dirAbsent: false, apps: mockEnv.installedApps });
  },
  ancoValidateApkPath(p) {
    mockEnv.nativeCalls.push({ fn: "ancoValidateApkPath", path: p });
    return JSON.stringify({ ok: true, code: 0, normalizedPath: p, error: "" });
  }
};

globalThis.__mockSysParam = {
  getSync(key, defVal) {
    if (mockEnv.paramThrows) throw new Error("param_get_err");
    if (key === "persist.dijun.anco_native.enable") return mockEnv.paramVal;
    if (key === "dijun.anco_native.cache_ready") return mockEnv.cacheReadyParam;
    if (key === "persist.dijun.anco_gms_overlay.mode") return mockEnv.gmsModeParamVal;
    if (key === "persist.dijun.anco_mitee_pay.enable") return mockEnv.miteePayParamVal;
    if (key === "const.app_comp.image.privacy_version") return mockEnv.privacyVerParam;
    if (key === "const.app_comp.image.preset_version") return mockEnv.presetVerParam;
    if (key === "persist.hmos_fusion_mgr.ctl.privacyprotocol.enable") return mockEnv.privacyEnableParam;
    if (key === "persist.hmos_fusion_mgr.ctl.privacyprotocol.status") return mockEnv.privacyStatusParam;
    if (key === "hmos_fusion_mgr.ctl.restart_device") return mockEnv.restartDeviceParam;
    return defVal;
  },
  setSync(key, val) {
    if (mockEnv.paramThrows) throw new Error("param_set_err");
    mockEnv.eventLog.push(`param:${key}=${String(val)}`);
    if (key === "persist.dijun.anco_native.enable") {
      mockEnv.paramVal = String(val);
      if (String(val) === "0") {
        if (!mockEnv.stickContainerRunning) {
          mockEnv.containerRunning = false;
        }
        if (mockEnv.fusionEnabled && mockEnv.preparedAt >= Date.now()) {
          mockEnv.preparedAt = Math.max(1, Date.now() - 10);
        }
      } else if (String(val) === "1") {
        if (mockEnv.fusionEnabled) {
          /* Realistic init -> dijun-anco-opt1-ctl.sh start receipt on enable=1 */
          mockEnv.preparedAt = Date.now();
          mockEnv.cacheReadyParam = "1";
          mockEnv.containerRunning = false;
        } else {
          mockEnv.containerRunning = true;
        }
      }
    }
    if (key === "persist.dijun.anco_gms_overlay.mode") mockEnv.gmsModeParamVal = String(val);
    if (key === "persist.dijun.anco_mitee_pay.enable") mockEnv.miteePayParamVal = String(val);
  }
};

globalThis.__mockFusionNapi = new Proxy({}, {
  get(_t, prop) {
    if (mockEnv.fusionOverrides && Object.prototype.hasOwnProperty.call(mockEnv.fusionOverrides, prop)) {
      return mockEnv.fusionOverrides[prop];
    }
    if (!mockEnv.fusionEnabled) return undefined;
    const api = {
      OsType: { HMOS_ENV: 0, LINUX_ENV: 1, OSTYPE_COUNT: 2 },
      SourceType: { TYPE_DROI: 0, TYPE_ABOARD: 1, TYPE_COUNT: 3 },
      ContainerStatus: { STARTED: 0, STOPPED: 1 },
      StopContainerReason: { STOP_REASON_MANUAL_CLEAN: 2, STOP_REASON_OTHER: 100 },
      async setPrivacyStatusV2(record, sourceType) {
        mockEnv.fusionCalls.push({ fn: "setPrivacyStatusV2", record: { ...record }, sourceType });
        if (mockEnv.fusionSetPrivacyRc !== 0) {
          const e = new Error("privacy_err");
          e.code = mockEnv.fusionSetPrivacyRc;
          throw e;
        }
        if (mockEnv.fusionPersistPrivacy) {
          mockEnv.fusionPrivacyRecord = {
            protocolVersion: record.protocolVersion,
            operation: record.operation
          };
          mockEnv.privacyEnableParam = "true";
          mockEnv.privacyStatusParam = "1";
        }
        return 0;
      },
      async getPrivacyStatusV2(protocolType, sourceType) {
        mockEnv.fusionCalls.push({ fn: "getPrivacyStatusV2", protocolType, sourceType });
        if (!mockEnv.fusionPrivacyRecord) return { protocolVersion: "", operation: -1 };
        return { ...mockEnv.fusionPrivacyRecord };
      },
      async getLastValidPrivacyStatus(protocolType, sourceType) {
        mockEnv.fusionCalls.push({ fn: "getLastValidPrivacyStatus", protocolType, sourceType });
        if (!mockEnv.fusionPrivacyRecord) return { protocolVersion: "", operation: -1 };
        return { ...mockEnv.fusionPrivacyRecord };
      },
      async prepareEnvAsync(osType, callback, option) {
        mockEnv.fusionCalls.push({ fn: "prepareEnvAsync", osType, option: { ...option }, hasCb: typeof callback?.notifyFusionEnvStateChange === "function" });
        mockEnv.eventLog.push("fusion:prepareEnvAsync");
        if (typeof callback?.notifyFusionEnvStateChange === "function") {
          callback.notifyFusionEnvStateChange(2);
        }
        if (mockEnv.fusionPrepareRc !== 0) return mockEnv.fusionPrepareRc;
        await new Promise(r => setTimeout(r, 2));
        mockEnv.preparedAt = Date.now();
        mockEnv.containerRunning = false;
        mockEnv.fusionEnvState = 2;
        return 0;
      },
      async startContainer(osType) {
        mockEnv.fusionCalls.push({ fn: "startContainer", osType });
        mockEnv.eventLog.push("fusion:startContainer");
        if (mockEnv.fusionStartRc !== 0) return mockEnv.fusionStartRc;
        mockEnv.fusionRunningStatus = 0;
        mockEnv.containerRunning = true;
        return 0;
      },
      async stopContainer(osType, reason, isForce) {
        mockEnv.fusionCalls.push({ fn: "stopContainer", osType, reason, isForce });
        mockEnv.eventLog.push("fusion:stopContainer");
        if (mockEnv.fusionStopRc !== 0) return mockEnv.fusionStopRc;
        mockEnv.fusionRunningStatus = 1;
        if (!mockEnv.stickContainerRunning) mockEnv.containerRunning = false;
        return 0;
      },
      async getRunningStatus(osType) {
        mockEnv.fusionCalls.push({ fn: "getRunningStatus", osType });
        return mockEnv.fusionRunningStatus;
      },
      async getEnvState(osType) {
        mockEnv.fusionCalls.push({ fn: "getEnvState", osType });
        mockEnv.eventLog.push("fusion:getEnvState");
        return mockEnv.fusionEnvState;
      }
    };
    return api[prop];
  }
});

globalThis.__mockFilePicker = {
  DocumentViewPicker: class {
    async select(_opts) {
      if (mockEnv.pickerCancel) return [];
      return mockEnv.pickerUris;
    }
  }
};

globalThis.__mockRouter = {
  stack: ["pages/Index"],
  pushUrl(o) { mockEnv.routerCalls.push({ op: "pushUrl", ...o }); this.stack.push(o.url); },
  replaceUrl(o) { mockEnv.routerCalls.push({ op: "replaceUrl", ...o }); this.stack[this.stack.length - 1] = o.url; },
  back() { mockEnv.routerCalls.push({ op: "back" }); if (this.stack.length > 1) this.stack.pop(); },
  getLength() { return String(this.stack.length); },
};

globalThis.__mockPasteboard = {
  MIMETYPE_TEXT_PLAIN: "text/plain",
  createData(mime, text) { return { mime, text }; },
  getSystemPasteboard() {
    return { async setData(d) { mockEnv.pasteboardText = d.text; } };
  }
};

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@ohos:") || specifier.startsWith("@app:")) {
      return { url: "mock://" + encodeURIComponent(specifier), shortCircuit: true };
    }
    if ((specifier.startsWith("./") || specifier.startsWith("../")) && !path.extname(specifier) && context.parentURL?.startsWith("file:")) {
      const parentDir = path.dirname(fileURLToPath(context.parentURL));
      const tsCand = path.resolve(parentDir, specifier + ".ts");
      if (fs.existsSync(tsCand)) {
        return { url: pathToFileURL(tsCand).href, shortCircuit: true };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, _ctx, nextLoad) {
    if (!url.startsWith("mock://")) return nextLoad(url, _ctx);
    const spec = decodeURIComponent(url.slice("mock://".length));
    if (spec === "@app:org.paeoniaos.device.services/entry/dijuncontrolnapi") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockAnCoNative;" };
    }
    if (spec === "@ohos:systemParameterEnhance") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockSysParam;" };
    }
    if (spec === "@ohos:hmos_fusion_manager_napi") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockFusionNapi;" };
    }
    if (spec === "@ohos:file.picker") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockFilePicker;" };
    }
    if (spec === "@ohos:router") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockRouter;" };
    }
    if (spec === "@ohos:pasteboard") {
      return { format: "module", shortCircuit: true, source: "export default globalThis.__mockPasteboard;" };
    }
    if (spec === "@ohos:hilog") {
      return { format: "module", shortCircuit: true, source: "export default { info() {}, warn() {}, error() {} };" };
    }
    if (spec === "@ohos:app.ability.UIAbility" || spec === "@ohos:app.ability.UIExtensionAbility") {
      return { format: "module", shortCircuit: true, source: "export default class BaseAbility {}" };
    }
    return { format: "module", shortCircuit: true, source: "export default {};" };
  }
});

/* Minimal ViewPU engine tracking dependencies, dirty elements, TextInput IME safety, & node tree */
let nextElmtId = 1;
let curView = null;
let curElmtId = -1;

class UINode {
  constructor(tag, elmtId, initArgs) {
    this.tag = tag; this.elmtId = elmtId; this.initArgs = initArgs;
    this.props = {}; this.children = []; this.parent = null;
  }
}

class ObservedPropertySimplePU {
  constructor(val, owningView) { this._v = val; this._view = owningView; this._deps = new Set(); }
  get() { if (curView === this._view && curElmtId >= 0) this._deps.add(curElmtId); return this._v; }
  set(v) {
    if (this._v !== v) {
      this._v = v;
      for (const id of this._deps) this._view._dirtyElmts.add(id);
    }
  }
  purgeDependencyOnElmtId(id) { this._deps.delete(id); }
  aboutToBeDeleted() { this._deps.clear(); }
}

class ViewPU {
  constructor() {
    this._id = nextElmtId++;
    this._dirtyElmts = new Set();
    this._factories = new Map();
    this._nodes = new Map();
    this._stack = [];
    this._root = null;
  }
  id__() { return this._id; }
  aboutToBeDeletedInternal() {}
  finalizeConstruction() {}
  observeComponentCreation2(fn) {
    const elmtId = nextElmtId++;
    this._factories.set(elmtId, fn);
    const prevV = curView, prevId = curElmtId;
    curView = this; curElmtId = elmtId;
    try { fn(elmtId, true); } finally { curView = prevV; curElmtId = prevId; }
  }
  updateDirtyElements() {
    const ids = Array.from(this._dirtyElmts);
    this._dirtyElmts.clear();
    for (const id of ids) {
      const fn = this._factories.get(id);
      const node = this._nodes.get(id);
      if (!fn || !node) continue;
      const prevV = curView, prevId = curElmtId;
      curView = this; curElmtId = id;
      this._reRenderTarget = node;
      try { fn(id, false); } finally {
        this._reRenderTarget = null;
        curView = prevV; curElmtId = prevId;
      }
    }
    return ids.length;
  }
}

function makeComp(tag, isLeaf = false) {
  const c = {
    create(...args) {
      const v = curView;
      if (v._reRenderTarget) { v._reRenderTarget.initArgs = args; return; }
      const n = new UINode(tag, curElmtId, args);
      v._nodes.set(curElmtId, n);
      if (v._stack.length > 0) {
        const p = v._stack[v._stack.length - 1];
        p.children.push(n); n.parent = p;
      } else { v._root = n; }
      if (!isLeaf) v._stack.push(n);
      v._lastNode = n;
    },
    createWithChild(...args) { this.create(...args); },
    createWithLabel(...args) { this.create(...args); },
    pop() {
      if (isLeaf) throw new Error(`FORBIDDEN .pop() on leaf ${tag}`);
      if (curView && !curView._reRenderTarget && curView._stack.length > 0) {
        curView._stack.pop();
        curView._lastNode = curView._stack[curView._stack.length - 1] || null;
      }
    }
  };
  for (const prop of [
    "width", "height", "padding", "margin", "backgroundColor", "backgroundBlurStyle", "borderRadius", "border",
    "alignItems", "justifyContent", "flexShrink", "layoutWeight", "constraintSize",
    "fontSize", "maxFontScale", "fontWeight", "fontColor", "textAlign", "maxLines",
    "textOverflow", "wordBreak", "visibility", "onClick", "onChange", "placeholderColor",
    "align", "clip", "scrollBar", "scrollBarWidth", "onDidScroll", "onScroll", "onScrollEdge",
    "edgeEffect", "backdropBlur", "backgroundBlurStyle", "strokeWidth", "color",
    "vertical", "checked", "draggable", "selectedColor", "switchPointColor", "switchStyle", "trackColor",
    "blockColor", "trackThickness", "showSteps", "accessibilityText", "enabled",
    "linearGradient", "shadow", "onTouch", "hitTestBehavior", "opacity", "objectFit"
  ]) {
    c[prop] = (val) => {
      const n = curView._reRenderTarget || curView._lastNode || curView._stack[curView._stack.length - 1];
      if (n) n.props[prop] = val;
    };
  }
  return c;
}

class MockLocalStorage {
  constructor(init = {}) {
    this._m = new Map(Object.entries(init || {}));
  }
  get(k) { return this._m.get(k); }
  setOrCreate(k, v) { this._m.set(k, v); return true; }
}

Object.assign(globalThis, {
  ViewPU, ObservedPropertySimplePU, LocalStorage: MockLocalStorage,
  SubscriberManager: { Get() { return { delete() {} }; } },
  Stack: makeComp("Stack"),
  Column: makeComp("Column"), Row: makeComp("Row"), Scroll: makeComp("Scroll"),
  Image: makeComp("Image", true), ImageFit: { Contain: 0, Cover: 1, Auto: 2, Fill: 3 },
  Text: makeComp("Text"), TextInput: makeComp("TextInput", true), Button: makeComp("Button"),
  Toggle: makeComp("Toggle"), Slider: makeComp("Slider", true), Radio: makeComp("Radio", true),
  Divider: makeComp("Divider", true), SymbolGlyph: makeComp("SymbolGlyph", true),
  ButtonType: { Normal: 0 }, ToggleType: { Checkbox: 0, Switch: 1, Button: 2 },
  SliderStyle: { OutSet: 0, InSet: 1 }, Axis: { Vertical: 0, Horizontal: 1 },
  HorizontalAlign: { Start: 0, Center: 1 }, VerticalAlign: { Center: 1 },
  Alignment: { TopStart: 0, Center: 4, Bottom: 7 },
  FlexAlign: { Start: 0, Center: 1, End: 2, SpaceBetween: 3, SpaceEvenly: 5 },
  GradientDirection: { Left: 0, Top: 1, Right: 2, Bottom: 3 },
  HitTestMode: { Default: 0, Block: 1, Transparent: 2, None: 3 },
  FontWeight: { Normal: 400, Medium: 500, Bold: 700 }, TextAlign: { Start: 0, Center: 1, End: 2 },
  TextOverflow: { Ellipsis: 1 }, WordBreak: { NORMAL: 0, BREAK_ALL: 1, BREAK_WORD: 2 },
  Visibility: { Visible: 0, None: 2 }, BarState: { Auto: 1 }, EdgeEffect: { Spring: 0 },
  registerNamedRoute(factory, _name, info) {
    if (info && info.pagePath && typeof factory === "function") {
      mockEnv.namedRouteFactories.set(info.pagePath, factory);
    }
  },
});

function renderInitial(view) {
  const prevV = curView, prevId = curElmtId;
  curView = view; curElmtId = -1;
  try { view.initialRender(); } finally { curView = prevV; curElmtId = prevId; }
}

function walk(n, fn) {
  if (!n) return;
  fn(n);
  for (const c of n.children) walk(c, fn);
}

function btnLabel(b) {
  const out = [];
  if (b.tag === "Button" && b.initArgs && typeof b.initArgs[0] === "string") {
    out.push(b.initArgs[0]);
  }
  walk(b, (x) => { if (x.tag === "Text") out.push(String(x.initArgs[0] ?? "")); });
  return out.join("");
}

function findBtns(root, pat) {
  const res = [];
  walk(root, (n) => {
    if (n.tag === "Button") {
      const l = btnLabel(n);
      if (typeof pat === "string" ? l.includes(pat) : pat.test(l)) res.push(n);
    }
  });
  return res;
}

function findToggles(root) {
  const res = [];
  walk(root, (n) => { if (n.tag === "Toggle") res.push(n); });
  return res;
}

function toggleIsOn(t) {
  return Boolean(t && t.initArgs && t.initArgs[0] && t.initArgs[0].isOn);
}

function allTexts(root) {
  const res = [];
  walk(root, (n) => { if (n.tag === "Text") res.push(String(n.initArgs[0] ?? "")); });
  return res;
}

let pass = 0, fail = 0;
async function test(name, fn) {
  try {
    await fn();
    pass++;
    console.log(`  [PASS] ${name}`);
  } catch (e) {
    fail++;
    console.error(`  [FAIL] ${name}: ${e.message}`);
  }
}

async function main() {
  const ancoBridgeMod = await import(pathToFileURL(path.join(ETS_DIR, "model/AnCoBridge.ts")).href);
  const ancoPageMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/AnCoPlanBPage.ts")).href);
  const indexMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/Index.ts")).href);
  const entryMod = await import(pathToFileURL(path.join(ETS_DIR, "entryability/EntryAbility.ts")).href);
  const extMod = await import(pathToFileURL(path.join(ETS_DIR, "extension/SettingsMenuExtAbility.ts")).href);
  const safeBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);

  await test("TS1_APK_AND_PKG_VALIDATORS", async () => {
    const vOk = ancoBridgeMod.validateApkInputPath("file://docs/Download/demo%201.apk");
    assert.equal(vOk.ok, true);
    assert.equal(vOk.normalizedPath, "/storage/Users/currentUser/Download/demo 1.apk");

    for (const bad of [
      "",
      "/storage/Users/currentUser/Download/../etc/a.apk",
      "file://docs/Download/%2e%2e/a.apk",
      "/storage/Users/currentUser/Download/app.hap",
      "/storage/Users/currentUser/Download/a;id.apk",
      "/storage/Users/currentUser/Download/a$(id).apk",
      "/storage/Users/currentUser/Download/.apk",
      "/storage/Users/currentUser/Download/" + "x".repeat(252) + ".apk"
    ]) {
      assert.equal(ancoBridgeMod.validateApkInputPath(bad).ok, false, `Must reject ${bad}`);
    }

    assert.equal(ancoBridgeMod.validateAndroidPkgName("com.tencent.mm").ok, true);
    assert.equal(ancoBridgeMod.validateAndroidPkgName("com.android.systemui").ok, false);
    assert.equal(ancoBridgeMod.validateAndroidPkgName("com.evil;id").ok, false);
    assert.equal(ancoBridgeMod.validateAndroidPkgName("nodot").ok, false);
  });

  await test("TS2_STATUS_PARSER_EDGE_CASES", async () => {
    const bad = ancoBridgeMod.parseAnCoCombinedStatusJson("{truncated", "0");
    assert.equal(bad.ok, false);
    assert.equal(bad.containerEnabledParam, false);

    const good = ancoBridgeMod.parseAnCoCombinedStatusJson(mockEnv.statusJson, "1");
    assert.equal(good.ok, true);
    assert.equal(good.containerEnabledParam, true);
    assert.equal(good.nativeStatus.containerPid, 5120);
    assert.equal(good.nativeStatus.brokersDeclared, 40);
    assert.equal(good.freezerStatus.state, "FROZEN");
    assert.equal(good.freezerStatus.lastThawUnder5ms, true);
  });

  await test("TS3_INDEX_TAB_SWITCH_AND_ABILITY_ROUTING", async () => {
    const secBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
    mockEnv.routerCalls.length = 0;
    secBus.setActiveSection("android_compat");
    const idx = new indexMod.Index(undefined, {});
    renderInitial(idx);
    const tabBtn = findBtns(idx._root, /安卓容器详细管理/)[0];
    assert.ok(tabBtn, "Index android_compat section must render detailed AnCo manager entry button");
    tabBtn.props.onClick();
    assert.equal(mockEnv.routerCalls.some((c) => c.op === "pushUrl" && c.url === "pages/AnCoPlanBPage"), true);
    idx.aboutToBeDeleted();
    secBus.setActiveSection("hub");

    const ext = new extMod.default();
    let loaded = "";
    ext.onSessionCreate({ parameters: { menuKey: "dijun_anco_planb" } }, {
      getUIExtensionHostWindowProxy: () => ({ getWindowAvoidArea: () => ({ topRect: { height: 0 }, bottomRect: { height: 0 } }) }),
      loadContent(p) { loaded = p; }
    });
    assert.equal(loaded, "pages/AnCoPlanBPage");
    ext.onSessionDestroy(null);

    const ent = new entryMod.default();
    let entLoaded = "";
    ent.onCreate({ parameters: { menuKey: "dijun_anco_planb" } }, {});
    ent.onWindowStageCreate({ getMainWindow() {}, loadContent(p) { entLoaded = p; } });
    assert.equal(entLoaded, "pages/AnCoPlanBPage");
    ent.onDestroy();
  });

  await test("TS4_ANCO_PAGE_INTERACTIVE_FLOWS_AND_IME_SAFETY", async () => {
    mockEnv.paramVal = "0";
    mockEnv.paramThrows = false;
    mockEnv.nativeCalls.length = 0;
    safeBus.setDarkMode(false);
    safeBus.updateSafeArea(48, 24, 0, 0);

    const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();

    const texts = allTexts(page._root);
    assert.ok(texts.some((t) => t.includes("运行实例 5120")), "Must render live container instance id");
    assert.ok(texts.some((t) => t.includes("已冻结省电")), "Must render live freezer state");
    assert.ok(texts.some((t) => t.includes("/storage/Users/currentUser/Download")), "Must display xbind_server Download path");
    assert.ok(texts.some((t) => t.includes("绿锁隐身仅屏蔽常规解锁检测，不伪造硬件 TEE 证明")), "Must display honest privacy disclosure");

    /* Verify BOTH TextInputs are IME-safe (do NOT mark themselves dirty on onChange) */
    const inputs = [];
    walk(page._root, (n) => { if (n.tag === "TextInput") inputs.push(n); });
    assert.equal(inputs.length, 2, "Expected 2 TextInputs (APK path + uninstall pkg)");
    inputs[0].props.onChange("/storage/Users/currentUser/Download/../evil.apk");
    assert.equal(page._dirtyElmts.has(inputs[0].elmtId), false, "APK TextInput must not self-subscribe!");
    inputs[1].props.onChange("com.example.demo");
    assert.equal(page._dirtyElmts.has(inputs[1].elmtId), false, "Uninstall TextInput must not self-subscribe!");
    page.updateDirtyElements();

    /* Try installing malicious path -> blocked client-side before NAPI */
    const beforeInst = mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").length;
    findBtns(page._root, "校验并安装 APK")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    assert.equal(mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").length, beforeInst,
      "Malicious traversal path must be blocked before NAPI install");

    /* Pick valid APK via DocumentViewPicker & install */
    findBtns(page._root, "从文件管理选择本地 .apk 文件")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    findBtns(page._root, "校验并安装 APK")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    assert.equal(mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").length, beforeInst + 1);

    /* Toggle container enable -> writes persist.dijun.anco_native.enable */
    const toggleNode = findToggles(page._root)[0];
    assert.ok(toggleNode, "Container enable native Toggle must exist");
    mockEnv.fusionEnabled = true;
    const prevParam = mockEnv.paramVal;
    toggleNode.props.onChange(!toggleIsOn(toggleNode));
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    assert.notEqual(mockEnv.paramVal, prevParam, "Toggle must update persist.dijun.anco_native.enable");

    /* Freeze / Thaw / Restart actions */
    for (const [label, act] of [["强制冻结", "freeze"], ["瞬时解冻", "thaw"], ["重启容器", "restart"]]) {
      findBtns(page._root, new RegExp("^" + label + "$"))[0].props.onClick();
      await new Promise((r) => setTimeout(r, 10));
      page.updateDirtyElements();
      assert.ok(mockEnv.nativeCalls.some((c) => c.fn === "ancoControlAsync" && c.action === act), `Missing ${act} call`);
    }

    /* Uninstall app via button + copy shared dir */
    findBtns(page._root, /^卸载包名$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    assert.ok(mockEnv.nativeCalls.some((c) => c.fn === "ancoUninstallApkAsync" && c.pkg === "com.example.demo"));

    findBtns(page._root, "复制下载互通目录路径")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(mockEnv.pasteboardText, "/storage/Users/currentUser/Download");

    /* Dark mode live reactivity */
    safeBus.setDarkMode(true);
    assert.ok(page.updateDirtyElements() > 0, "AnCoPlanBPage must react to Dark Mode");
    assert.equal(page._root.props.backgroundColor, "#000000");
    safeBus.setDarkMode(false);

    page.aboutToBeDeleted();
  });

  await test("TS5_ZERO_MIDDLE_DOT_AND_SETTINGS_MENU_CHECK", async () => {
    const tsFiles = [];
    (function scan(d) {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const fp = path.join(d, e.name);
        if (e.isDirectory()) scan(fp);
        else if (e.name.endsWith(".ts") || e.name.endsWith(".json")) tsFiles.push(fp);
      }
    })(path.resolve(ETS_DIR, ".."));
    for (const f of tsFiles) {
      const txt = fs.readFileSync(f, "utf8");
      assert.equal(txt.includes("\u00B7"), false, `Forbidden U+00B7 in ${f}`);
      assert.equal(txt.includes("\u30FB"), false, `Forbidden U+30FB in ${f}`);
      assert.equal(txt.includes("\u5B89\u53EF"), false, `Forbidden legacy term in ${f}`);
      assert.equal(txt.includes("\u5353\u6613"), false, `Forbidden legacy alias in ${f}`);
      assert.equal(txt.includes("dijun_anco_native_ctl"), false, `P2-01 stale dijun_anco_native_ctl string in ${f}`);
      assert.equal(txt.includes("自动经 bms_broker SA 66816 同步桌面图标"), false, `P2-01 stale auto-sync string in ${f}`);
    }
    /* Verify Option 1 (#502) snake_case APK metadata fallback in listInstalledApksAsync */
    const savedApps = mockEnv.installedApps;
    mockEnv.installedApps = [
      { package: "com.opt1.snake", label: "Opt1Snake", main_activity: ".SnakeMain", version_name: "2.3.4" }
    ];
    const brSnake = new ancoBridgeMod.AnCoBridge();
    const snakeRes = await brSnake.listInstalledApksAsync();
    mockEnv.installedApps = savedApps;
    assert.equal(snakeRes.ok, true);
    assert.equal(snakeRes.apps.length, 1);
    assert.equal(snakeRes.apps[0].mainActivity, ".SnakeMain");
    assert.equal(snakeRes.apps[0].versionName, "2.3.4");
    const pagesJson = JSON.parse(fs.readFileSync(path.resolve(ETS_DIR, "../resources/base/profile/main_pages.json"), "utf8"));
    assert.ok(pagesJson.src.includes("pages/AnCoPlanBPage"), "main_pages.json missing AnCoPlanBPage");
    const menuJson = JSON.parse(fs.readFileSync(path.resolve(ETS_DIR, "../resources/base/profile/settings_menu.json"), "utf8"));
    assert.ok(menuJson.menus.some((m) => m.key === "dijun_anco_planb"), "settings_menu.json missing dijun_anco_planb");
  });

  await test("TS6_R2_STALE_ASYNC_RACE_AND_GEOMETRIC_LAYOUT_AUDIT", async () => {
    /* Part A (R2-F5): Stale out-of-order status refresh MUST NOT clobber newer toggle state */
    mockEnv.fusionEnabled = true;
    let resolveStale = null;
    const origGetStatus = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    let calls = 0;
    mockEnv.paramVal = "0";
    globalThis.__mockAnCoNative.ancoGetStatusAsync = () => {
      calls++;
      if (calls === 1) {
        return new Promise((r) => { resolveStale = r; });
      }
      return origGetStatus();
    };
    const racePage = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(racePage);
    await new Promise(r => setTimeout(r, 2));
    assert.equal(typeof resolveStale, "function");
    /* User taps toggle BEFORE initial status fetch resolves -> enables container */
    const tNode = findToggles(racePage._root)[0];
    tNode.props.onChange(!toggleIsOn(tNode));
    await new Promise((r) => setTimeout(r, 15));
    racePage.updateDirtyElements();
    assert.equal(mockEnv.paramVal, "1");
    /* Now resolve the stale pre-toggle fetch with disabled state -> MUST be discarded! */
    resolveStale(JSON.stringify({
      ok: true, source: "direct", autoFreeze: true,
      nativeStatusState: "absent", freezerStatusState: "absent",
      nativeStatus: null, freezerStatus: null
    }));
    await new Promise((r) => setTimeout(r, 15));
    racePage.updateDirtyElements();
    assert.equal(toggleIsOn(findToggles(racePage._root)[0]), true,
      "R2-F5 stale pre-toggle refresh must NOT clobber newer enabled UI state");
    racePage.aboutToBeDeleted();
    globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;

    /* Part B (R2-F6): Quantitative 360vp / 320vp@1.1x / 360vp@1.75x eldercare / 800x360 landscape audit */
    function glyphWidthVp(text, fontSize, fontScale, maxFontScale) {
      const effScale = Math.min(fontScale, maxFontScale || 3.2);
      const effSize = fontSize * effScale;
      let w = 0;
      for (const ch of String(text || "")) {
        const cp = ch.codePointAt(0);
        w += (cp >= 0x2E80) ? effSize * 1.02 : effSize * 0.56;
      }
      return w;
    }
    function auditAnCoLayout(vpW, fontScale, safeTop, safeLeft, safeRight) {
      safeBus.updateSafeArea(safeTop, 24, safeLeft, safeRight);
      const p = new ancoPageMod.AnCoPlanBPage(undefined, {});
      renderInitial(p);
      const header = p._root.children.at(-1);
      const hPad = header.props.padding || {};
      const headerH = (hPad.top || 0) + (hPad.bottom || 0) + 34;
      assert.ok(headerH <= 100, `Header too tall (${headerH}vp) at vpW=${vpW} scale=${fontScale}`);

      const contentW = vpW - (16 + safeLeft) - (16 + safeRight);
      const issues = [];
      walk(p._root, (n) => {
        if (n.tag === "Row" && n.children.length >= 2) {
          const space = Number(n.initArgs[0]?.space || 0);
          const innerW = contentW - 28; /* inside 14vp card padding */
          const btns = n.children.filter((c) => c.tag === "Button");
          if (btns.length === n.children.length && btns.every((b) => b.props.layoutWeight === 1)) {
            const eachW = (innerW - space * (btns.length - 1)) / btns.length;
            for (const b of btns) {
              const padL = b.props.padding?.left ?? 0;
              const padR = b.props.padding?.right ?? 0;
              const availW = eachW - padL - padR;
              const lbl = btnLabel(b);
              const tNode = b.children.find((c) => c.tag === "Text");
              const fs = Number(tNode?.props.fontSize || 12.5);
              const mfs = Number(tNode?.props.maxFontScale || 1.25);
              const ml = Number(tNode?.props.maxLines || 1);
              const needW = glyphWidthVp(lbl, fs, fontScale, mfs);
              if (needW > availW * ml + 2) {
                issues.push(`Overflow btn "${lbl}": need=${needW.toFixed(1)} > avail=${(availW * ml).toFixed(1)}`);
              }
            }
          }
        }
      });
      p.aboutToBeDeleted();
      assert.deepEqual(issues, [], `Layout overflow at ${vpW}vp@${fontScale}x: ${issues.join("; ")}`);
    }
    auditAnCoLayout(360, 1.0, 48, 0, 0);
    auditAnCoLayout(360, 1.0, 8, 0, 0);
    auditAnCoLayout(320, 1.1, 48, 0, 0);
    auditAnCoLayout(360, 1.75, 48, 0, 0);
    auditAnCoLayout(800, 1.0, 24, 39, 16);
  });

  await test("TS7_STAGE3_GMS_MICROG_TRISTATE_OVERLAY_AND_ROLLBACK", async () => {
    mockEnv.gmsModeParamVal = "off";
    mockEnv.paramVal = "0";
    mockEnv.containerRunning = false;
    mockEnv.fusionEnabled = false;
    mockEnv.denyControl = false;
    mockEnv.nativeCalls.length = 0;

    const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();

    const texts = allTexts(page._root);
    assert.ok(texts.some((t) => t.includes("GMS / microG 按需只读覆层")), "Must render Stage 3 overlay card");
    assert.ok(!texts.some((t) => t.includes("一、") || t.includes("三、") || t.includes("硬件与系统")),
      "b000028 T6: Must remove legacy dual-tab and numbered essay headings");
    assert.ok(texts.some((t) => t.includes("基础分区只读零改动")), "Must display RO base partition protection");
    assert.ok(texts.some((t) => t.includes("STRONG_INTEGRITY") && t.includes("Keybox")), "Must display Fail-Closed compliance note");

    /* Switch off -> microg (single execution path: via gms_overlay_ctl, zero duplicate param write!) */
    findBtns(page._root, /^microG$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.ok(mockEnv.nativeCalls.some((c) => c.fn === "ancoControlAsync" && c.action === "gms_microg"));

    /* P1-12: microg -> gms MUST request explicit confirmation BEFORE calling gms_gms */
    const gmsCallsBefore = mockEnv.nativeCalls.filter((c) => c.fn === "ancoControlAsync" && c.action === "gms_gms").length;
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(
      mockEnv.nativeCalls.filter((c) => c.fn === "ancoControlAsync" && c.action === "gms_gms").length,
      gmsCallsBefore,
      "P1-12 microg -> gms MUST NOT execute switch before explicit confirmation"
    );
    findBtns(page._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    assert.ok(mockEnv.nativeCalls.some((c) => c.fn === "ancoControlAsync" && c.action === "gms_gms"));

    /* Probe action */
    findBtns(page._root, /^刷新覆层探测$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.ok(mockEnv.nativeCalls.some((c) => c.fn === "ancoControlAsync" && c.action === "gms_probe"));

    /* Switch back to off with restart_required=true telemetry: restart hint MUST say 卸载旧覆层 (R2 P2-4) */
    const origGetForOff = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => JSON.stringify({
      ok: true, source: "direct", autoFreeze: true,
      nativeStatusState: "ok", nativeStatus: {ok:true, action:"stop", running:false, err:"", fusion_ctl_ret:0},
      freezerStatusState: "absent", gmsOverlayStatusState: "ok",
      gmsOverlayStatus: {
        mode: "off", active: false, format: "none", active_version: "",
        mount_count: 0, resident_daemons: 0, base_partition_dirty: false,
        restart_required: true, rollback_clean: true, host_mountinfo_leaked: false,
        packages: { microg: { present: false, ready: false }, gms: { present: false, ready: false } },
        last_action: "apply", last_error: ""
      }
    });
    findBtns(page._root, /^关闭$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.ok(allTexts(page._root).some((t) => t.includes("卸载旧覆层")), "R2 P2-4 off restart hint must mention unmount");
    globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetForOff;

    /* One-click rollback */
    findBtns(page._root, /^一键回滚关闭$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.ok(mockEnv.nativeCalls.some((c) => c.fn === "ancoControlAsync" && c.action === "gms_rollback"));

    /* Fail-Closed: denied overlay switch MUST NOT mutate persist.dijun.anco_gms_overlay.mode */
    mockEnv.denyControl = true;
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "off", "Fail-Closed must keep mode=off when validation fails");
    mockEnv.denyControl = false;

    /* R2 P2-4: -38 (NAPI absent) MUST Fail-Closed for enabling microg/gms, only allow off rollback */
    const b = new ancoBridgeMod.AnCoBridge();
    const origCtlFn = globalThis.__mockAnCoNative.ancoControlAsync;
    globalThis.__mockAnCoNative.ancoControlAsync = async () => JSON.stringify({ ok: false, code: -38, error: "napi_absent" });
    const fcEnable = await b.setGmsOverlayModeAsync("gms");
    assert.equal(fcEnable.ok, false, "R2 P2-4: -38 MUST NOT falsely succeed when enabling gms");
    assert.equal(mockEnv.gmsModeParamVal, "off", "R2 P2-4: -38 MUST NOT write gms param without validation");
    const fcOff = await b.setGmsOverlayModeAsync("off");
    assert.equal(fcOff.ok, true, "R2 P2-4: -38 safe off rollback allowed");
    globalThis.__mockAnCoNative.ancoControlAsync = origCtlFn;

    /* Invalid mode rejected by client guard */
    const badRes = await b.setGmsOverlayModeAsync("invalid_mode");
    assert.equal(badRes.ok, false);
    assert.equal(badRes.code, -22);

    page.aboutToBeDeleted();
  });

  await test("TS8_OFFICIAL_HMOS_FUSION_MANAGER_NAPI_S1_CHAIN", async () => {
    const ctrlBridgeMod = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
    mockEnv.fusionEnabled = true;
    mockEnv.fusionCalls.length = 0;
    mockEnv.fusionRunningStatus = 1;
    mockEnv.fusionEnvState = 0;
    mockEnv.fusionPrivacyRecord = null;
    mockEnv.fusionSetPrivacyRc = 0;
    mockEnv.fusionPersistPrivacy = true;
    mockEnv.fusionPrepareRc = 0;
    mockEnv.fusionStartRc = 0;
    mockEnv.fusionStopRc = 0;
    mockEnv.privacyVerParam = "";
    mockEnv.presetVerParam = "";
    mockEnv.privacyEnableParam = "";
    mockEnv.privacyStatusParam = "";
    mockEnv.restartDeviceParam = "false";
    mockEnv.paramVal = "0";

    const br = new ancoBridgeMod.AnCoBridge();
    assert.equal(br.isOfficialFusionNapiAvailable(), true);

    /* 1. Fallback version params when const.app_comp.image.* absent */
    const defVer = br.readFusionVersionParams();
    assert.equal(defVer.privacyVersion, "1402");
    assert.equal(defVer.presetVersion, "PHGSI-LGRP1-CHN 104.5.5.130DH(SP2)");
    assert.equal(defVer.privacyFromParam, false);
    assert.equal(defVer.presetFromParam, false);

    /* 2. Dynamic version params read when present */
    mockEnv.privacyVerParam = "1405";
    mockEnv.presetVerParam = "PHGSI-LGRP1-CHN 104.5.5.130DH(SP10)";
    const dynVer = br.readFusionVersionParams();
    assert.equal(dynVer.privacyVersion, "1405");
    assert.equal(dynVer.presetVersion, "PHGSI-LGRP1-CHN 104.5.5.130DH(SP10)");
    assert.equal(dynVer.privacyFromParam, true);
    assert.equal(dynVer.presetFromParam, true);

    /* 3. Fail-Closed when setPrivacyStatusV2 returns 0 but fails to persist on readback */
    mockEnv.fusionPersistPrivacy = false;
    const unpersisted = await br.acceptFusionPrivacyV2Async();
    assert.equal(unpersisted.ok, false);
    assert.equal(unpersisted.persisted, false);
    mockEnv.fusionPersistPrivacy = true;

    /* 4. Full native S1 start chain via setContainerEnableAsync(true):
     *    setPrivacyStatusV2 -> getPrivacyStatusV2 verify -> prepareEnvAsync -> startContainer(0) */
    mockEnv.privacyVerParam = "";
    mockEnv.presetVerParam = "";
    mockEnv.fusionCalls.length = 0;
    const enRes = await br.setContainerEnableAsync(true);
    assert.equal(enRes.ok, true);
    assert.equal(enRes.via, "hmos_fusion_manager_napi");
    assert.equal(mockEnv.paramVal, "1");
    const setPrivCall = mockEnv.fusionCalls.find((c) => c.fn === "setPrivacyStatusV2");
    assert.ok(setPrivCall, "Must invoke setPrivacyStatusV2");
    assert.equal(setPrivCall.record.protocolVersion, "1402");
    assert.equal(setPrivCall.record.imageVersion, "PHGSI-LGRP1-CHN 104.5.5.130DH(SP2)");
    assert.equal(setPrivCall.record.protocolType, 0);
    assert.equal(setPrivCall.record.operation, 0);
    assert.equal(setPrivCall.sourceType, 0);
    const prepCall = mockEnv.fusionCalls.find((c) => c.fn === "prepareEnvAsync");
    assert.ok(prepCall && prepCall.hasCb && prepCall.option.envFlags === 0 && prepCall.option.userId === 100);
    assert.equal(prepCall.option.privacyProtocol, "1402");
    assert.equal(prepCall.option.userProtocol, "1402");
    assert.ok(mockEnv.fusionCalls.some((c) => c.fn === "startContainer" && c.osType === 0));

    /* 5. Runtime status check: ContainerStatus.STARTED === 0 */
    const stAfterStart = await br.getFusionRuntimeStateAsync();
    assert.equal(stAfterStart.available, true);
    assert.equal(stAfterStart.runningStatus, 0);
    assert.equal(stAfterStart.containerStarted, true);
    assert.equal(stAfterStart.envState, 2);
    assert.equal(stAfterStart.privacyPersisted, true);

    /* 6. ControlBridge delegation & Stop chain */
    const cb = new ctrlBridgeMod.ControlBridge();
    const cbState = await cb.getFusionRuntimeStateAsync();
    assert.equal(cbState.containerStarted, true);
    const disRes = await br.setContainerEnableAsync(false);
    assert.equal(disRes.ok, true);
    assert.equal(disRes.via, "hmos_fusion_manager_napi");
    assert.equal(mockEnv.paramVal, "0");
    assert.ok(mockEnv.fusionCalls.some((c) => c.fn === "stopContainer" && c.osType === 0 && c.reason === 2 && c.isForce === false));
    const stAfterStop = await br.getFusionRuntimeStateAsync();
    assert.equal(stAfterStop.runningStatus, 1);
    assert.equal(stAfterStop.containerStarted, false);

    /* 7. Fail-Closed on SA 66854 error 1003 / 1013 (must NOT mutate persist.dijun.anco_native.enable) */
    mockEnv.fusionStartRc = 1003;
    const err1003 = await br.setContainerEnableAsync(true);
    assert.equal(err1003.ok, false);
    assert.equal(err1003.code, 1003);
    assert.equal(mockEnv.paramVal, "0");
    mockEnv.fusionStartRc = 0;

    mockEnv.restartDeviceParam = "true";
    const err1013 = await br.setContainerEnableAsync(true);
    assert.equal(err1013.ok, false);
    assert.equal(err1013.code, 1013);
    assert.equal(mockEnv.paramVal, "0");
    mockEnv.restartDeviceParam = "false";

    /* 8. UI button syncPrivacyAndPrepareAsync + versionCode=2000001 + .d.ts + zero dlopen */
    const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    const syncBtn = findBtns(page._root, "同步隐私协议并准备融合环境")[0];
    assert.ok(syncBtn, "Must render syncPrivacyAndPrepareAsync button");
    syncBtn.props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.ok(allTexts(page._root).some((t) => t.includes("官方融合服务:")));
    page.aboutToBeDeleted();

    const appJson = JSON.parse(fs.readFileSync(path.resolve(ETS_DIR, "../../../../AppScope/app.json5"), "utf8"));
    const packInfo = JSON.parse(fs.readFileSync(path.resolve(ETS_DIR, "../../../../pack.info"), "utf8"));
    assert.equal(appJson.app.versionCode, 3000004);
    assert.equal(packInfo.summary.app.version.code, 3000004);
    assert.equal(appJson.app.versionName, "3.0.4");
    assert.equal(packInfo.summary.app.version.name, "3.0.4");
    assert.equal(fs.existsSync(path.resolve(ETS_DIR, "../types/ohos.hmos_fusion_manager_napi.d.ts")), true);
    mockEnv.fusionEnabled = false;
  });

  await test("TS9_STAGE3_S4_6COMBO_UX_SIG_CONFLICT_AND_MITEE_PAY", async () => {
    mockEnv.gmsModeParamVal = "off";
    mockEnv.miteePayParamVal = "0";
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;
    mockEnv.nativeCalls.length = 0;

    /* 1. Verify all 6 combinations (off|microg|gms) x (mitee_pay=0|1) parser & summary labels */
    const combos = [
      ["off", false, "off", "(off, 0) [off]"],
      ["off", true, "off+s4", "(off, 1) [off+s4]"],
      ["microg", false, "microg", "(microg, 0) [microg]"],
      ["microg", true, "microg+s4", "(microg, 1) [microg+s4]"],
      ["gms", false, "gms", "(gms, 0) [gms]"],
      ["gms", true, "gms+s4", "(gms, 1) [gms+s4]"]
    ];
    for (const [m, s4, expCombo, expPair] of combos) {
      assert.equal(ancoBridgeMod.formatOverlayComboKey(m, s4), expCombo);
      assert.ok(ancoBridgeMod.formatOverlayComboSummary(m, s4).includes(expPair));
      const snap = ancoBridgeMod.parseAnCoCombinedStatusJson(JSON.stringify({
        ok: true, source: "direct", autoFreeze: true,
        nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "ok",
        gmsOverlayStatus: {
          schema: "dijun.anco.opt1.s3.status.v2",
          mode: m, s4_pay_enabled: s4, combo: expCombo, active: (m !== "off" || s4),
          format: "erofs", active_version: "1.0", s4_version: s4 ? "s4-1.0" : "",
          canonical_slots: 12, mount_count: s4 ? 1 : 0, residual_mounts: 0, residual_loops: 0,
          resident_daemons: 0, base_partition_dirty: false, restart_required: false,
          rollback_clean: true, host_mountinfo_leaked: false,
          fail_closed: {
            hardware_attestation_spoofed: false, strongbox_spoofed: false, keybox_injected: false,
            tee_untouched: true, drm_hdcp_untouched: true, camera_daemon_untouched: true
          },
          packages: {
            microg: { present: true, ready: true, format: "erofs", version: "0.3.6", file_count: 10, error: "" },
            gms: { present: true, ready: true, format: "erofs", version: "16.0", file_count: 12, error: "" },
            s4_pay: { present: true, ready: true, format: "erofs", version: "s4-1.0", file_count: 2, error: "" }
          },
          last_action: "status", last_error: ""
        }
      }), "0", m, s4 ? "1" : "0");
      assert.equal(snap.gmsOverlayStatus.combo, expCombo);
      assert.equal(snap.gmsOverlayStatus.s4PayEnabled, s4);
      assert.equal(snap.gmsOverlayStatus.canonicalSlots, 12);
      assert.equal(snap.gmsOverlayStatus.residualMounts, 0);
      assert.equal(snap.gmsOverlayStatus.residualLoops, 0);
      assert.equal(snap.gmsOverlayStatus.s4PayPkg.ready, true);
      assert.equal(snap.miteePayEnabledParam, s4);
    }

    /* 2. Cross-signature switch warning microg <-> gms and UI rendering */
    assert.equal(ancoBridgeMod.isCrossGmsSignatureSwitch("microg", "gms"), true);
    assert.equal(ancoBridgeMod.isCrossGmsSignatureSwitch("gms", "microg"), true);
    assert.equal(ancoBridgeMod.isCrossGmsSignatureSwitch("off", "microg"), false);
    assert.equal(ancoBridgeMod.isCrossGmsSignatureSwitch("microg", "off"), false);

    const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();

    let texts = allTexts(page._root);
    assert.ok(texts.some((t) => t.includes("6 组合健康态")), "Must render 6-combo overlay health summary");
    assert.ok(texts.some((t) => t.includes("MiTEE 硬件指纹支付透明合规声明")), "Must render MiTEE pay compliance header");
    assert.ok(
      texts.some((t) => t.includes("本机正版 MiTEE 硬件") && t.includes("绝不伪造 Keybox 或 StrongBox") && t.includes("绝不触碰任何 DRM")),
      "Must render transparent MiTEE compliance disclosure"
    );

    /* off -> microg -> gms triggers P1-12 pre-confirm, then after confirmation surfaces signature conflict hint */
    findBtns(page._root, /^microG$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "microg", "P1-12 unconfirmed microg -> gms MUST keep param at microg");
    findBtns(page._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    texts = allTexts(page._root);
    assert.ok(
      texts.some((t) => t.includes("签名冲突告警 (microG 轻量覆层 至 GMS 完整覆层)")),
      "microg -> gms after confirmation must surface prominent signature conflict cache cleanup warning"
    );

    /* gms -> microg also triggers P1-12 pre-confirm and after confirmation surfaces signature conflict warning */
    findBtns(page._root, /^microG$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "gms", "P1-12 unconfirmed gms -> microg MUST keep param at gms");
    findBtns(page._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    texts = allTexts(page._root);
    assert.ok(
      texts.some((t) => t.includes("签名冲突告警 (GMS 完整覆层 至 microG 轻量覆层)")),
      "gms -> microg after confirmation must surface prominent signature conflict cache cleanup warning"
    );

    /* 3. Independent MiTEE hardware fingerprint payment toggle: 0 -> 1 -> 0 + Fail-Closed on param error */
    const getPayToggle = () => findToggles(page._root)[1];
    assert.ok(getPayToggle(), "Must render independent MiTEE pay native Toggle");
    assert.equal(toggleIsOn(getPayToggle()), false);
    getPayToggle().props.onChange(true);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.miteePayParamVal, "1", "Toggle ON must write persist.dijun.anco_mitee_pay.enable=1");
    assert.equal(toggleIsOn(getPayToggle()), true);

    /* .130 DAC 0664 fallback: when direct systemParameterEnhance.setSync throws,
     * setMiteePayEnableAsync falls back cleanly to privileged ctrl_agent IPC! */
    mockEnv.paramThrows = true;
    mockEnv.denyControl = false;
    getPayToggle().props.onChange(false);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.miteePayParamVal, "0", "DAC fallback via ctrl_agent must write persist.dijun.anco_mitee_pay.enable=0");
    assert.equal(toggleIsOn(getPayToggle()), false, "DAC fallback success must update UI toggle");
    assert.ok(
      mockEnv.nativeCalls.some((c) => c.fn === "ancoControlAsync" && c.action === "mitee_pay_disable"),
      "Must invoke ancoControlAsync('mitee_pay_disable') when direct setSync is denied"
    );

    /* Dual Fail-Closed: when BOTH direct param write AND ctrl_agent IPC fail, toggle MUST NOT flip */
    mockEnv.denyControl = true;
    getPayToggle().props.onChange(true);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.miteePayParamVal, "0", "Dual failure must leave param unchanged");
    assert.equal(toggleIsOn(getPayToggle()), false, "Dual failure must not flip UI state");
    mockEnv.denyControl = false;
    mockEnv.paramThrows = false;

    /* Toggle ON then OFF cleanly via direct param */
    getPayToggle().props.onChange(true);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.miteePayParamVal, "1", "Toggle ON must write persist.dijun.anco_mitee_pay.enable=1");
    getPayToggle().props.onChange(false);
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.miteePayParamVal, "0", "Toggle OFF must write persist.dijun.anco_mitee_pay.enable=0");
    assert.equal(toggleIsOn(getPayToggle()), false);

    /* [P1-3] Stale pre-restart status JSON (s4_pay_enabled=true, restart_required=false)
     * MUST NOT overwrite newly disabled MiTEE toggle or erase the restart hint! */
    const origStatusJson = mockEnv.statusJson;
    mockEnv.statusJson = JSON.stringify({
      ok: true, source: "direct", autoFreeze: true,
      nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "ok",
      gmsOverlayStatus: {
        schema: "dijun.anco.opt1.s3.status.v2",
        mode: "microg", s4_pay_enabled: true, combo: "microg+s4", active: true,
        mount_count: 3, canonical_slots: 12, residual_mounts: 0, residual_loops: 0,
        resident_daemons: 0, base_partition_dirty: false, host_mountinfo_leaked: false,
        restart_required: false,
        fail_closed: {
          hardware_attestation_spoofed: false, strongbox_spoofed: false, keybox_injected: false,
          tee_untouched: true, drm_hdcp_untouched: true, camera_daemon_untouched: true
        },
        packages: {
          microg: { present: true, ready: true, version: "0.3.6", file_count: 4, error: "" },
          gms: { present: false, ready: false, version: "", file_count: 0, error: "not_staged" },
          s4_pay: { present: true, ready: true, version: "1.0.0", file_count: 1, error: "" }
        },
        last_error: ""
      }
    });
    mockEnv.gmsModeParamVal = "microg";
    mockEnv.miteePayParamVal = "1";
    page.refreshStatusAsync();
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    assert.equal(toggleIsOn(getPayToggle()), true);
    getPayToggle().props.onChange(false);
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    assert.equal(mockEnv.miteePayParamVal, "0", "Disabling MiTEE pay must write param=0");
    assert.equal(toggleIsOn(getPayToggle()), false, "Stale JSON s4_pay_enabled=true must not re-enable UI toggle");
    texts = allTexts(page._root);
    assert.ok(texts.some((t) => t.includes("已关闭") && t.includes("待重启生效")), "Headline must reflect pending disabled state");
    assert.ok(texts.some((t) => t.includes("重启容器") && t.includes("卸除支付覆层")), "Stale JSON restart_required=false must not wipe restart hint");

    /* [P1-3 + P1-12] Fail-Closed reject on microg -> gms after confirm must NOT leak red signature conflict banner */
    mockEnv.denyControl = true;
    page.__gmsSigConflictHint.set("");
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();
    findBtns(page._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    assert.equal(String(page.__gmsSigConflictHint.get()), "", "Fail-Closed rejected gms switch must not leave stale sig conflict alert");
    mockEnv.denyControl = false;
    mockEnv.statusJson = origStatusJson;

    page.aboutToBeDeleted();
  });

  await test("TS10_P0_02_UNIFIED_START_BARRIER_STRICT_RC_AND_CONCURRENCY", async () => {
    const ctrlBridgeMod = await import(pathToFileURL(path.join(ETS_DIR, "model/ControlBridge.ts")).href);
    const origStart = mockEnv.fusionStartRc;
    mockEnv.fusionEnabled = true;
    mockEnv.fusionCalls.length = 0;
    mockEnv.eventLog.length = 0;
    mockEnv.fusionPrivacyRecord = null;
    mockEnv.fusionPersistPrivacy = true;
    mockEnv.fusionPrepareRc = 0;
    mockEnv.fusionStartRc = 0;
    mockEnv.fusionStopRc = 0;
    mockEnv.fusionEnvState = 2;
    mockEnv.restartDeviceParam = "false";
    mockEnv.paramVal = "0";
    mockEnv.gmsModeParamVal = "off";
    mockEnv.miteePayParamVal = "0";
    mockEnv.containerRunning = false;
    mockEnv.stickContainerRunning = false;
    mockEnv.customStatusJson = null;
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;

    const br = new ancoBridgeMod.AnCoBridge();
    const resStart = await br.setContainerEnableAsync(true);
    assert.equal(resStart.ok, true, "Unified start transaction must succeed");
    assert.ok(resStart.requestId && resStart.requestId.startsWith("anco-enable-"), "Must attach unique requestId");

    /* P0-02: Single shared eventLog proves enable=1 -> prepareEnv -> getEnvState -> status barrier -> startContainer */
    const idxParam = mockEnv.eventLog.indexOf("param:persist.dijun.anco_native.enable=1");
    const idxPrep = mockEnv.eventLog.indexOf("fusion:prepareEnvAsync");
    const idxEnv = mockEnv.eventLog.indexOf("fusion:getEnvState");
    const idxStatus = mockEnv.eventLog.lastIndexOf("native:ancoGetStatusAsync");
    assert.ok(mockEnv.eventLog.indexOf("native:ancoGetStatusAsync") < idxParam);
    const idxStart = mockEnv.eventLog.indexOf("fusion:startContainer");
    assert.ok(
      idxParam >= 0 && idxPrep > idxParam && idxEnv > idxPrep && idxStatus > idxEnv && idxStart > idxStatus,
      "P0-02 single shared eventLog must prove enable=1 < prepareEnv < getEnvState < ancoGetStatus < startContainer: " +
      JSON.stringify(mockEnv.eventLog)
    );

    /* Strict return code & env state validator checks */
    assert.equal(ancoBridgeMod.parseStrictNapiReturnCode(0).valid, true);
    assert.equal(ancoBridgeMod.parseStrictNapiReturnCode(undefined).valid, false);
    assert.equal(ancoBridgeMod.parseStrictNapiReturnCode(null).valid, false);
    assert.equal(ancoBridgeMod.parseStrictNapiReturnCode(Number.NaN).valid, false);
    assert.equal(ancoBridgeMod.parseStrictNapiReturnCode("0").valid, false);
    assert.equal(ancoBridgeMod.parseStrictNapiReturnCode({}).valid, false);
    assert.equal(ancoBridgeMod.isKnownReadyFusionEnvState(1), true);
    assert.equal(ancoBridgeMod.isKnownReadyFusionEnvState(2), true);
    assert.equal(ancoBridgeMod.isKnownReadyFusionEnvState(0), false);
    assert.equal(ancoBridgeMod.isKnownReadyFusionEnvState(999), false);
    assert.equal(ancoBridgeMod.isKnownReadyFusionEnvState(-1), false);

    /* Codex P0-02 Counterexample 1: getEnvState=999, status absent, status denied, status throw -> ALL MUST Fail-Closed & NEVER call startContainer! */
    mockEnv.paramVal = "0";
    mockEnv.fusionCalls.length = 0;
    mockEnv.fusionOverrides = { getEnvState: async () => 999 };
    const env999Res = await br.setContainerEnableAsync(true);
    mockEnv.fusionOverrides = null;
    assert.equal(env999Res.ok, false, "Codex P0-02: getEnvState=999 MUST Fail-Closed");
    assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 0, "getEnvState=999 must NOT call startContainer");
    assert.equal(mockEnv.paramVal, "0", "getEnvState=999 must roll back enable=0");

    for (const badState of ["absent", "denied", "invalid"]) {
      mockEnv.paramVal = "0";
      mockEnv.fusionCalls.length = 0;
      mockEnv.customStatusJson = JSON.stringify({
        ok: true, source: "direct", nativeStatusState: badState,
        freezerStatusState: "absent", gmsOverlayStatusState: "absent",
        nativeStatus: null
      });
      const stBad = await br.setContainerEnableAsync(true);
      assert.equal(stBad.ok, false, `Codex P0-02: nativeStatusState=${badState} MUST Fail-Closed`);
      assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 0,
        `nativeStatusState=${badState} must NOT call startContainer`);
      assert.equal(mockEnv.paramVal, "0", `nativeStatusState=${badState} must roll back enable=0`);
    }
    mockEnv.customStatusJson = null;

    const origGetStatusFn = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => { throw new Error("ipc_read_denied"); };
    mockEnv.paramVal = "0";
    mockEnv.fusionCalls.length = 0;
    const stThrow = await br.setContainerEnableAsync(true);
    globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatusFn;
    assert.equal(stThrow.ok, false, "Codex P0-02: throwing ancoGetStatusAsync MUST Fail-Closed");
    assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 0,
      "throwing ancoGetStatusAsync must NOT call startContainer");
    assert.equal(mockEnv.paramVal, "0", "throwing ancoGetStatusAsync must roll back enable=0");

    /* Codex P0-02 Counterexample 2: config_cache_synced=false, s3_sync_prepared=false, isulad_running=false, ok=false */
    const barrierFaults = [
      { name: "config_cache_synced=false", patch: { config_cache_synced: false } },
      { name: "s3_sync_prepared=false", patch: { s3_sync_prepared: false } },
      { name: "isulad_running=false", patch: { isulad_running: false } },
      { name: "nativeStatus.ok=false", patch: { ok: false, err: "prep_failed" } }
    ];
    for (const bf of barrierFaults) {
      mockEnv.paramVal = "0";
      mockEnv.fusionCalls.length = 0;
      const baseObj = JSON.parse(mockEnv.statusJson);
      Object.assign(baseObj.nativeStatus, bf.patch);
      mockEnv.customStatusJson = JSON.stringify(baseObj);
      const bRes = await br.setContainerEnableAsync(true);
      assert.equal(bRes.ok, false, `Codex P0-02: ${bf.name} MUST Fail-Closed`);
      assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 0,
        `${bf.name} must NOT call startContainer`);
      assert.equal(mockEnv.paramVal, "0", `${bf.name} must roll back enable=0`);
    }
    mockEnv.customStatusJson = null;

    /* Non-numeric return from startContainer -> Fail-Closed -74 AND rolls back enable=0! */
    mockEnv.paramVal = "0";
    mockEnv.fusionOverrides = { startContainer: async () => undefined };
    const badStart = await br.setContainerEnableAsync(true);
    mockEnv.fusionOverrides = null;
    mockEnv.fusionStartRc = origStart;
    assert.equal(badStart.ok, false, "P0-02 undefined startContainer return MUST Fail-Closed");
    assert.equal(badStart.code, -74, "P0-02 invalid return yields -74");
    assert.equal(badStart.rollbackAttempted, true);
    assert.equal(badStart.rollbackOk, true);
    assert.equal(mockEnv.paramVal, "0", "P0-02 failed startContainer must roll back enable=0");

    /* P0-02 Rollback failure propagation: startContainer fails AND rollback enable=0 fails -> rollbackOk=false! */
    mockEnv.paramVal = "0";
    mockEnv.fusionOverrides = {
      startContainer: async () => {
        mockEnv.paramThrows = true;
        mockEnv.denyControl = true;
        return 1003;
      }
    };
    const rbFailRes = await br.setContainerEnableAsync(true);
    mockEnv.fusionOverrides = null;
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;
    assert.equal(rbFailRes.ok, false);
    assert.equal(rbFailRes.code, 1003);
    assert.equal(rbFailRes.rollbackAttempted, true, "Must record rollbackAttempted=true");
    assert.equal(rbFailRes.rollbackOk, false, "Must propagate rollbackOk=false without swallowing error");
    assert.equal(rbFailRes.rollbackCode, -13, "Must propagate rollback error code -13");
    assert.ok(rbFailRes.message.includes("未能自动恢复关闭状态"), "Must surface rollback failure in message");

    /* Codex P0-02 Counterexample 4: Fallback IPC contradictory {ok:true, code:-13} & missing code -> Fail-Closed! */
    const origCtl = globalThis.__mockAnCoNative.ancoControlAsync;
    mockEnv.paramVal = "0";
    mockEnv.paramThrows = true;
    globalThis.__mockAnCoNative.ancoControlAsync = async () => JSON.stringify({ ok: true, code: -13, via: "ctrl_agent" });
    const contraRes = await br.setContainerEnableAsync(true);
    assert.equal(contraRes.ok, false, "Codex P0-02: {ok:true, code:-13} MUST Fail-Closed");
    assert.equal(contraRes.code, -13, "Codex P0-02: MUST preserve -13 and NEVER rewrite to 0");

    globalThis.__mockAnCoNative.ancoControlAsync = async () => JSON.stringify({ ok: true, via: "ctrl_agent" });
    const missingCodeRes = await br.setContainerEnableAsync(true);
    assert.equal(missingCodeRes.ok, false, "Codex P0-02: {ok:true} missing numeric code MUST Fail-Closed");
    assert.equal(missingCodeRes.code, -74, "Codex P0-02: missing numeric code returns -74");
    globalThis.__mockAnCoNative.ancoControlAsync = origCtl;
    mockEnv.paramThrows = false;

    /* Stop path: if both direct param set AND fallback ctrl_agent fail, MUST NOT report ok! */
    mockEnv.paramVal = "1";
    mockEnv.paramThrows = true;
    mockEnv.denyControl = true;
    const badStop = await br.setContainerEnableAsync(false);
    assert.equal(badStop.ok, false, "P0-02 fallback control failure MUST Fail-Closed, never mask as ok");
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;

    /* Codex P0-02 Counterexample 3: Cross-instance concurrency!
     * Instance A (e.g. AnCoPlanBPage) suspends in prepareEnvAsync while Instance B (e.g. ControlBridge) calls stop! */
    const brInstanceA = new ancoBridgeMod.AnCoBridge();
    const cbOther = new ctrlBridgeMod.ControlBridge();
    const brInstanceB = cbOther.getAnCoFusionBridge();
    assert.notEqual(brInstanceA, brInstanceB, "Must use two distinct AnCoBridge instances");
    let releasePrep = null;
    mockEnv.fusionOverrides = {
      prepareEnvAsync: () => new Promise((r) => { releasePrep = () => { mockEnv.preparedAt = Date.now(); mockEnv.containerRunning = false; r(0); }; })
    };
    mockEnv.paramVal = "0";
    mockEnv.fusionRunningStatus = 1;
    const p1 = brInstanceA.setContainerEnableAsync(true);
    await new Promise((r) => setTimeout(r, 10));
    const p2 = await brInstanceB.setContainerEnableAsync(false);
    assert.equal(p2.ok, false, "Codex P0-02: cross-instance stop during active start MUST be rejected");
    assert.equal(p2.code, -16, "Codex P0-02: cross-instance lifecycle conflict returns -16 (EBUSY)");
    assert.equal(typeof releasePrep, "function", "prepareEnvAsync barrier must be paused while p2 ran");
    const callCount = mockEnv.nativeCalls.length;
    assert.equal((await brInstanceB.runControlActionAsync("restart", p2.requestId)).code, -16);
    assert.equal((await brInstanceB.runControlActionAsync("enable")).code, -16);
    assert.equal(mockEnv.nativeCalls.length, callCount);
    releasePrep();
    const r1 = await p1;
    assert.equal(r1.ok, true, "First lifecycle request completes cleanly");
    assert.equal(mockEnv.paramVal, "1", "Final enable param stays consistent (=1) with STARTED state");
    assert.equal(mockEnv.fusionRunningStatus, 0, "Final fusion state stays STARTED (=0)");
    mockEnv.fusionOverrides = null;

    let resumeStop;
    mockEnv.fusionOverrides = { stopContainer: () => new Promise(r => { resumeStop = r; }) };
    const stop = brInstanceA.setContainerEnableAsync(false);
    const count = mockEnv.nativeCalls.length;
    assert.equal((await brInstanceB.runControlActionAsync("restart")).code, -16);
    assert.equal(mockEnv.nativeCalls.length, count);
    resumeStop(0);
    assert.equal((await stop).ok, true);
    mockEnv.fusionCalls.length = 0;
    mockEnv.fusionOverrides = { getEnvState: undefined };
    mockEnv.customStatusJson = JSON.stringify({ok:true,source:"direct_denied",nativeStatusState:"denied"});
    mockEnv.eventLog.length = 0;
    assert.equal((await br.setContainerEnableAsync(true)).code, -38);
    assert.equal((await br.runControlActionAsync("enable")).code, -38);
    assert.equal(mockEnv.eventLog.length, 0);
    mockEnv.fusionOverrides = null;
    for (const fields of [{running:true}, {action:"stop"}, {action:"restart"}, {fusion_ctl_ret:-13},
             {fusion_ctl_ret:"0"}, {err:undefined}, {request_id:"stale"}, {timestamp_ms:1}, {quiescing:true},
             {config_cache_synced:false}, {isulad_running:false}, {s3_sync_prepared:false}, {ok:false}, {}]) {
      const baseClean = JSON.parse(mockEnv.statusJson);
      Object.assign(baseClean.nativeStatus, {
        running: false, container_alive: false, boot_completed: false,
        container_status: "STOPPED", action: "prepare_env",
        p06_runtime_dir_state: "ok", isula_var_link_state: "ok_symlink",
        config_cache_synced: true, isulad_running: true, s3_sync_prepared: true
      });
      baseClean.nativeStatusMtimeMs = 1;
      const poisoned = JSON.parse(mockEnv.statusJson);
      Object.assign(poisoned.nativeStatus, {running:false, container_alive:false, boot_completed:false,
        container_status:"STOPPED", action:"sync_config_cache"}, fields);
      poisoned.nativeStatusMtimeMs = 1;
      const origSetSyncLoop = globalThis.__mockSysParam.setSync;
      mockEnv.customStatusJson = JSON.stringify(baseClean);
      globalThis.__mockSysParam.setSync = (k, v) => {
        origSetSyncLoop(k, v);
        if (k === "persist.dijun.anco_native.enable" && String(v) === "1") {
          /* Phase 1: opt1-ctl start writes clean prepare_env receipt so waitForOpt1StartReady passes */
          baseClean.nativeStatusMtimeMs = Date.now();
          mockEnv.customStatusJson = JSON.stringify(baseClean);
        }
      };
      mockEnv.fusionOverrides = { prepareEnvAsync: async () => {
        /* Phase 2: inject poisoned receipt right before verifyPrepareBarrierReadyAsync */
        if (Object.keys(fields).length) poisoned.nativeStatusMtimeMs = Date.now();
        mockEnv.customStatusJson = JSON.stringify(poisoned);
        return 0;
      }};
      try {
        assert.equal((await br.setContainerEnableAsync(true)).ok, false, JSON.stringify(fields));
        assert.equal(mockEnv.paramVal, "0");
      } finally {
        globalThis.__mockSysParam.setSync = origSetSyncLoop;
      }
    }
    mockEnv.customStatusJson = null;
    for (const cancel of [true, false]) {
      let late;
      mockEnv.fusionOverrides = {prepareEnvAsync: () => new Promise(r => { late = r; })};
      const realTimer = globalThis.setTimeout;
      try {
        if (!cancel) globalThis.setTimeout = (f, ms) => realTimer(f, ms > 10000 ? 10 : ms);
        const wait = br.setContainerEnableAsync(true);
        await new Promise(r => realTimer(r, 3));
        if (cancel) br.cancelPendingPreparation();
        const result = await wait;
        assert.equal(result.code, cancel ? -125 : -110);
        assert.equal(result.rollbackOk, true);
        assert.equal(mockEnv.paramVal, "0");
        late(0);
        await new Promise(r => realTimer(r, 2));
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, false);
      } finally { globalThis.setTimeout = realTimer; }
    }
    assert.equal(mockEnv.fusionCalls.filter(c => c.fn === "startContainer").length, 0);
    mockEnv.fusionOverrides = null;

    /* P0-02 Round 4: (a) Late enable after -110 timeout & (b) after -125 cancel MUST NOT leave paramVal="1"
     * and MUST NOT prematurely claim rollbackOk=true while enable is unsettled! */
    for (const isCancel of [false, true]) {
      const origCtlLate = globalThis.__mockAnCoNative.ancoControlAsync;
      const realTimer = globalThis.setTimeout;
      let releaseLateEnable = null;
      const ctlEvents = [];
      mockEnv.paramVal = "0";
      mockEnv.paramThrows = true;
      mockEnv.customStatusJson = null;
      mockEnv.containerRunning = false;
      mockEnv.preparedAt = 1;
      globalThis.__mockAnCoNative.ancoControlAsync = (action, extra) => {
        ctlEvents.push({ action, extra });
        if (action === "enable") {
          return new Promise((resolve) => {
            releaseLateEnable = () => {
              mockEnv.paramVal = "1";
              resolve(JSON.stringify({ ok: true, code: 0, action: "enable", via: "ctrl_agent" }));
            };
          });
        }
        if (action === "disable") {
          mockEnv.paramVal = "0";
          return Promise.resolve(JSON.stringify({ ok: true, code: 0, action: "disable", via: "ctrl_agent" }));
        }
        return origCtlLate(action, extra);
      };
      try {
        if (!isCancel) globalThis.setTimeout = (f, ms) => realTimer(f, ms > 10000 ? 15 : ms);
        const startP = br.setContainerEnableAsync(true);
        await new Promise((r) => realTimer(r, 4));
        assert.equal(typeof releaseLateEnable, "function", "Pending enable write must be suspended in flight");
        if (isCancel) br.cancelPendingPreparation();
        const resLate = await startP;
        assert.equal(resLate.ok, false);
        assert.equal(resLate.code, isCancel ? -125 : -110);
        assert.equal(resLate.rollbackAttempted, true);
        assert.equal(resLate.rollbackOk, false, "P0-02 MUST NOT report rollbackOk=true while in-flight enable is unsettled");
        assert.equal(resLate.rollbackError, "in_flight_enable_unsettled");
        /* Concurrent new transaction while late enable is still unsettled MUST be rejected EBUSY (-16)
         * and observable lock state MUST match active===true */
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, true,
          "Observable lock active MUST be true while late enable is unsettled");
        const busyDuringComp = await br.setContainerEnableAsync(true);
        assert.equal(busyDuringComp.ok, false);
        assert.equal(busyDuringComp.code, -16);
        /* Now release the delayed old enable write (it writes paramVal="1") */
        releaseLateEnable();
        await new Promise((r) => realTimer(r, 15));
        assert.equal(mockEnv.paramVal, "0", "P0-02 late-settle compensator MUST restore paramVal to '0'");
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, false, "Lifecycle lock released after late compensation");
        assert.ok(ctlEvents.filter((e) => e.action === "disable").length >= 2,
          "Must invoke both immediate disable and post-settle compensating disable");
      } finally {
        globalThis.setTimeout = realTimer;
        globalThis.__mockAnCoNative.ancoControlAsync = origCtlLate;
        mockEnv.paramThrows = false;
      }
    }

    /* P0-02 Round 4: (c) Enable writes paramVal="1" then loses receipt (returns code=-1 or throws) -> MUST roll back! */
    for (const throwMode of [false, true]) {
      const origCtlLost = globalThis.__mockAnCoNative.ancoControlAsync;
      const lostEvents = [];
      mockEnv.paramVal = "0";
      mockEnv.paramThrows = true;
      mockEnv.containerRunning = false;
      mockEnv.preparedAt = 1;
      globalThis.__mockAnCoNative.ancoControlAsync = async (action) => {
        lostEvents.push(action);
        if (action === "enable") {
          mockEnv.paramVal = "1";
          if (throwMode) throw new Error("ipc_reply_lost_after_write");
          return JSON.stringify({ ok: false, code: -1, error: "reply_lost" });
        }
        if (action === "disable") {
          mockEnv.paramVal = "0";
          return JSON.stringify({ ok: true, code: 0, action: "disable", via: "ctrl_agent" });
        }
        return origCtlLost(action);
      };
      try {
        const lostRes = await br.setContainerEnableAsync(true);
        assert.equal(lostRes.ok, false);
        assert.equal(lostRes.code, -1);
        assert.equal(lostRes.rollbackAttempted, true, "Lost receipt after enable write MUST attempt rollback");
        assert.equal(lostRes.rollbackOk, true, "Rollback disable must succeed");
        assert.equal(mockEnv.paramVal, "0", "P0-02 lost receipt after enable write MUST NOT leave paramVal='1'");
        assert.deepEqual(lostEvents, ["enable", "disable"]);
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, false);
      } finally {
        globalThis.__mockAnCoNative.ancoControlAsync = origCtlLost;
        mockEnv.paramThrows = false;
      }
    }

    /* P0-02 Round 5: (d) Initial paramVal="1" (readable getSync, direct setSync fails -> IPC fallback),
     * pending enable encounters explicit cancel (-125) OR timeout (-110):
     * MUST hold observable active=true while unsettled, keep paramVal="1" without disable,
     * clear inFlightEnablePromise once settled (both resolve & reject), and let another instance disable -> 0! */
    for (const scenario of [
      { name: "cancel_resolve", isCancel: true, settleReject: false },
      { name: "timeout_resolve", isCancel: false, settleReject: false },
      { name: "cancel_reject", isCancel: true, settleReject: true }
    ]) {
      const origCtlInit1 = globalThis.__mockAnCoNative.ancoControlAsync;
      const origSetSync = globalThis.__mockSysParam.setSync;
      const realTimer = globalThis.setTimeout;
      let finishPendingEnable = null;
      const init1Events = [];
      const brStartInit1 = new ancoBridgeMod.AnCoBridge();
      const brStopInit1 = new ancoBridgeMod.AnCoBridge();
      assert.notEqual(brStartInit1, brStopInit1);
      mockEnv.paramVal = "1";
      mockEnv.paramThrows = false;
      mockEnv.customStatusJson = null;
      mockEnv.containerRunning = false;
      mockEnv.preparedAt = 1;
      mockEnv.fusionRunningStatus = 0;
      globalThis.__mockSysParam.setSync = () => { throw new Error("dac_set_denied_read_ok"); };
      globalThis.__mockAnCoNative.ancoControlAsync = (action, extra) => {
        init1Events.push({ action, extra });
        if (action === "enable") {
          return new Promise((resolve, reject) => {
            finishPendingEnable = () => {
              if (scenario.settleReject) {
                reject(new Error("late_enable_ipc_rejected"));
              } else {
                mockEnv.paramVal = "1";
                resolve(JSON.stringify({ ok: true, code: 0, action: "enable", via: "ctrl_agent" }));
              }
            };
          });
        }
        return origCtlInit1(action, extra);
      };
      try {
        if (!scenario.isCancel) globalThis.setTimeout = (f, ms) => realTimer(f, ms > 10000 ? 15 : ms);
        const startInit1P = brStartInit1.setContainerEnableAsync(true);
        await new Promise((r) => realTimer(r, 4));
        assert.equal(typeof finishPendingEnable, "function",
          `P0-02 init=1 (${scenario.name}): pending enable IPC must be in flight`);
        if (scenario.isCancel) brStartInit1.cancelPendingPreparation();
        const resInit1 = await startInit1P;
        assert.equal(resInit1.ok, false);
        assert.equal(resInit1.code, scenario.isCancel ? -125 : -110);
        assert.equal(resInit1.rollbackAttempted, false, "init=1 preserves original state without disable rollback");
        assert.equal(resInit1.rollbackOk, true);
        assert.equal(mockEnv.paramVal, "1", "init=1 MUST keep paramVal='1'");
        assert.equal(init1Events.filter((e) => e.action === "disable").length, 0,
          "init=1 early return MUST NOT issue disable");
        /* While unsettled, observable lock state MUST match EBUSY mutual exclusion */
        const lockDuringInFlight = ancoBridgeMod.getActiveLifecycleLockInfo();
        assert.equal(lockDuringInFlight.active, true,
          `P0-02 init=1 (${scenario.name}): active MUST be true while in-flight enable is unsettled`);
        const busyStop = await brStopInit1.setContainerEnableAsync(false);
        assert.equal(busyStop.ok, false);
        assert.equal(busyStop.code, -16, "Busy stop before settle returns -16 consistent with active=true");
        /* Release old enable and wait for settle cleanup */
        finishPendingEnable();
        await new Promise((r) => realTimer(r, 15));
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, false,
          `P0-02 init=1 (${scenario.name}): active MUST become false once old enable settles`);
        assert.equal(mockEnv.paramVal, "1", "Settled old enable keeps initial paramVal='1' semantics");
        /* Restore normal read/write and verify another instance disables cleanly (rc=0, paramVal='0') */
        globalThis.__mockSysParam.setSync = origSetSync;
        globalThis.__mockAnCoNative.ancoControlAsync = origCtlInit1;
        const stopAfterSettle = await brStopInit1.setContainerEnableAsync(false);
        assert.equal(stopAfterSettle.ok, true,
          `P0-02 init=1 (${scenario.name}): post-settle disable MUST succeed and never stay stuck at -16`);
        assert.equal(stopAfterSettle.code, 0);
        assert.equal(mockEnv.paramVal, "0",
          `P0-02 init=1 (${scenario.name}): final paramVal MUST converge to '0'`);
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, false);
      } finally {
        globalThis.setTimeout = realTimer;
        globalThis.__mockSysParam.setSync = origSetSync;
        globalThis.__mockAnCoNative.ancoControlAsync = origCtlInit1;
        mockEnv.paramThrows = false;
      }
    }

    /* P0-02 Round 5: (e) Initial paramVal="0", old enable settles right BEFORE first disable receipt returns
     * (overwriting param back to "1") -> MUST still issue a happens-after disable so final paramVal === "0"! */
    {
      const origCtlRace = globalThis.__mockAnCoNative.ancoControlAsync;
      const realTimer = globalThis.setTimeout;
      let releaseRaceEnable = null;
      let disableCalls = 0;
      mockEnv.paramVal = "0";
      mockEnv.paramThrows = true;
      mockEnv.customStatusJson = null;
      mockEnv.containerRunning = false;
      mockEnv.preparedAt = 1;
      globalThis.__mockAnCoNative.ancoControlAsync = (action, extra) => {
        if (action === "enable") {
          return new Promise((resolve) => {
            releaseRaceEnable = () => {
              mockEnv.paramVal = "1";
              resolve(JSON.stringify({ ok: true, code: 0, action: "enable", via: "ctrl_agent" }));
            };
          });
        }
        if (action === "disable") {
          disableCalls += 1;
          const callNo = disableCalls;
          if (callNo === 1) {
            /* First disable writes "0", then old enable settles and clobbers "1" BEFORE receipt returns! */
            mockEnv.paramVal = "0";
            return new Promise((resolve) => {
              realTimer(() => {
                if (typeof releaseRaceEnable === "function") {
                  releaseRaceEnable();
                  releaseRaceEnable = null;
                }
                realTimer(() => {
                  resolve(JSON.stringify({ ok: true, code: 0, action: "disable", via: "ctrl_agent" }));
                }, 4);
              }, 4);
            });
          }
          mockEnv.paramVal = "0";
          return Promise.resolve(JSON.stringify({ ok: true, code: 0, action: "disable", via: "ctrl_agent" }));
        }
        return origCtlRace(action, extra);
      };
      try {
        const raceStartP = br.setContainerEnableAsync(true);
        await new Promise((r) => realTimer(r, 4));
        assert.equal(typeof releaseRaceEnable, "function");
        br.cancelPendingPreparation();
        const raceRes = await raceStartP;
        assert.equal(raceRes.ok, false);
        assert.equal(raceRes.code, -125);
        assert.equal(raceRes.rollbackAttempted, true);
        assert.equal(raceRes.rollbackOk, true);
        assert.equal(mockEnv.paramVal, "0",
          "P0-02 init=0 race: old enable settling before first disable receipt MUST still converge to '0'");
        assert.ok(disableCalls >= 2, "Must issue a happens-after compensating disable after concurrent settle");
        assert.equal(ancoBridgeMod.getActiveLifecycleLockInfo().active, false);
        /* Verify subsequent transaction is completely unblocked */
        globalThis.__mockAnCoNative.ancoControlAsync = origCtlRace;
        mockEnv.paramThrows = false;
        const postRaceStop = await new ancoBridgeMod.AnCoBridge().setContainerEnableAsync(false);
        assert.equal(postRaceStop.ok, true);
        assert.equal(postRaceStop.code, 0);
      } finally {
        globalThis.setTimeout = realTimer;
        globalThis.__mockAnCoNative.ancoControlAsync = origCtlRace;
        mockEnv.paramThrows = false;
      }
    }
    assert.equal((await br.confirmRestartNewInstanceAsync("", 0, 0, 1, 0)).confirmed, false);
    for (const fields of [{stopping:true}, {quiescing:true}, {ondemand_sa_quiescing:true}, {state:"stopping"},
          {lifecycle_state:"QUIESCING"}, {action:"stop"}, {err:undefined}, {err:1}, {ok:false}, {fusion_ctl_ret:undefined},
          {fusion_ctl_ret:"0"}, {fusion_ctl_ret:-13}, {running:"true"}, {container_pid:"5120"}]) {
      const obj = JSON.parse(mockEnv.statusJson);
      Object.assign(obj.nativeStatus, fields);
      mockEnv.customStatusJson = JSON.stringify(obj);
      assert.equal((await br.confirmRestartNewInstanceAsync("rgm_hmos_cid", 42, 0, 1, 0)).confirmed, false, JSON.stringify(fields));
    }
    mockEnv.customStatusJson = null;
    /* P0-03: confirmRestartNewInstanceAsync honesty checks */
    mockEnv.containerRunning = true;
    mockEnv.containerPid = 5120;
    mockEnv.containerId = "rgm_hmos_cid";
    const sameInst = await br.confirmRestartNewInstanceAsync("rgm_hmos_cid", 5120, 0, 2, 0);
    assert.equal(sameInst.confirmed, false, "P0-03 unchanged PID/cid MUST NOT falsely confirm new instance");
    assert.equal(sameInst.aborted, false);
    const errBase = JSON.parse(mockEnv.statusJson);
    errBase.nativeStatus.ok = false;
    errBase.nativeStatus.err = "stop_quiesce_timeout_residuals_alive";
    mockEnv.customStatusJson = JSON.stringify(errBase);
    const abortInst = await br.confirmRestartNewInstanceAsync("rgm_hmos_cid", 5120, 0, 2, 0);
    assert.equal(abortInst.confirmed, false);
    assert.equal(abortInst.aborted, true, "P0-03 error status aborts restart confirmation");
    mockEnv.customStatusJson = null;
    mockEnv.containerPid = 5999;
    mockEnv.containerId = "rgm_hmos_cid_new";
    const newInst = await br.confirmRestartNewInstanceAsync("rgm_hmos_cid", 5120, 0, 2, 0);
    assert.equal(newInst.confirmed, true, "P0-03 changed PID & container_id confirms new instance");
    assert.equal(newInst.containerPid, 5999);
    mockEnv.containerPid = 5120;
    mockEnv.containerId = "rgm_hmos_cid";
    mockEnv.fusionEnabled = false;
  });

  await test("TS11_P1_01_INDEX_REAL_STATUS_SUMMARY_AND_REBOUND", async () => {
    const secBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
    mockEnv.paramVal = "0";
    mockEnv.gmsModeParamVal = "microg";
    mockEnv.miteePayParamVal = "0";
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;
    mockEnv.fusionEnabled = true;
    secBus.setActiveSection("android_compat");

    const idx = new indexMod.Index(undefined, {});
    renderInitial(idx);
    await new Promise((r) => setTimeout(r, 20));
    idx.updateDirtyElements();

    const texts = allTexts(idx._root);
    assert.ok(texts.some((t) => t.includes("实时运行态:")) && texts.some((t) => t.includes("进程号 5120")),
      "P1-01 Index must render real live container status summary");
    assert.ok(texts.some((t) => t.includes("扩展服务:")), "P1-01 Index must render live overlay summary");
    assert.equal(texts.some((t) => t.includes("Vulkan 与硬解编解码硬件加速直通")), false,
      "P1-01 retired fake hw_accel switch must not exist on Index");

    /* Rebound check on failure: toggle fails -> UI rebounds and shows Fail-Closed banner */
    const origStatus = mockEnv.statusJson;
    mockEnv.statusJson = JSON.stringify({
      ok: true, source: "direct", autoFreeze: true,
      nativeStatusState: "absent", freezerStatusState: "absent", gmsOverlayStatusState: "absent",
      nativeStatus: null, freezerStatus: null, gmsOverlayStatus: null
    });
    idx.refreshAnCoLiveStatusAsync();
    await new Promise((r) => setTimeout(r, 20));
    idx.updateDirtyElements();
    mockEnv.paramThrows = true;
    mockEnv.denyControl = true;
    const findAnCoToggle = () => {
      let found = null;
      const walkRow = (n) => {
        if (!n || found) return;
        if (n.props && n.props.visibility === Visibility.None) return;
        if (n.tag === "Row") {
          const rowTexts = allTexts(n);
          if (rowTexts.some((t) => t.includes("安卓方案运行总开关"))) {
            const ts = findToggles(n);
            if (ts.length > 0) { found = ts[0]; return; }
          }
        }
        for (const ch of n.children || []) walkRow(ch);
      };
      walkRow(idx._root);
      return found;
    };
    const toggleNode = findAnCoToggle();
    assert.ok(toggleNode, "Index android_compat must provide real unified native Toggle");
    assert.equal(toggleIsOn(toggleNode), false);
    toggleNode.props.onChange(true);
    await new Promise((r) => setTimeout(r, 20));
    idx.updateDirtyElements();
    assert.equal(toggleIsOn(findAnCoToggle()), false,
      "P1-01 failed toggle MUST rebound to previous real state");
    assert.ok(allTexts(idx._root).some((t) => t.includes("操作未生效") || t.includes("保持原状态") || t.includes("Fail-Closed")),
      "P1-01 failed toggle MUST show rebound error notice");
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;
    mockEnv.statusJson = origStatus;
    idx.aboutToBeDeleted();
    secBus.setActiveSection("hub");
  });

  await test("TS12_P1_12_CROSS_SIG_GMS_CANCEL_AND_STOP_FAILURE_ABORT", async () => {
    mockEnv.paramVal = "1";
    mockEnv.containerRunning = true;
    mockEnv.stickContainerRunning = false;
    mockEnv.gmsModeParamVal = "microg";
    mockEnv.miteePayParamVal = "0";
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;
    mockEnv.fusionEnabled = false;
    mockEnv.customStatusJson = null;
    mockEnv.nativeCalls.length = 0;

    const check = new ancoBridgeMod.AnCoBridge();
    const micro = "9bd06727e62796c0130eb6dab39b73157451582cbd138e86c468acc395d14165";
    const google = "5f2391277b1dbd489000467e4c2fa6af802430080457dce2f618992e9dfb5402";
    assert.equal(ancoBridgeMod.classifyGmsCertificate("com.google.android.gms", micro.toUpperCase().match(/../g).join(":")), "microg");
    assert.equal(ancoBridgeMod.classifyGmsCertificate("com.google.android.gms", google), "gms");
    assert.equal(ancoBridgeMod.classifyGmsCertificate("com.android.vending", google), "unknown");
    mockEnv.paramVal = "0";
    for (const fields of [{nativeStatusState:"denied",source:"direct_denied"}, {nativeStatusState:"absent"},
        {nativeStatus:null}, {running:undefined}, {running:"false"}, {stopping:true}, {quiescing:true},
        {ondemand_sa_quiescing:true}, {container_alive:true}, {param_state:"running"}, {fusion:"throw"}, {fusion:999}, {fusion:undefined}]) {
      const obj = JSON.parse(mockEnv.statusJson);
      Object.assign(obj.nativeStatus, {running:false, container_status:"STOPPED", container_alive:false,
        boot_completed:false, param_state:"stopped"},fields);
      if ("nativeStatusState" in fields || "nativeStatus" in fields) Object.assign(obj,fields);
      mockEnv.customStatusJson = JSON.stringify(obj);
      mockEnv.fusionEnabled = "fusion" in fields;
      if (mockEnv.fusionEnabled) mockEnv.fusionOverrides = {getRunningStatus: async () => {
        if (fields.fusion === "throw") throw new Error("unavailable");
        return fields.fusion;
      }};
      assert.equal((await check.confirmContainerStoppedAsync(1,0)).stopped, false);
      for (const mode of ["gms_gms","gms_microg","gms_off","gms_rollback","gms_probe"]) {
        assert.equal((await check.runControlActionAsync(mode)).ok, false);
      }
    }
    assert.equal(mockEnv.nativeCalls.filter(c => c.action?.startsWith("gms_")).length, 0);
    mockEnv.paramVal = "1";
    mockEnv.fusionEnabled = false;
    mockEnv.fusionOverrides = null;
    mockEnv.customStatusJson = null;
    const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page);
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();

    /* Codex P1-12 Counterexample 1: Suspended listInstalledApksAsync -> confirm click MUST be rejected with 0 gms_gms! */
    const origListFn = globalThis.__mockAnCoNative.ancoListApksAsync;
    let releaseList = null;
    globalThis.__mockAnCoNative.ancoListApksAsync = () => new Promise((r) => {
      releaseList = (payload) => r(payload);
    });
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    const queryingBtn = findBtns(page._root, /^核查中\.\.\.$/)[0];
    assert.ok(queryingBtn, "Codex P1-12: confirm button must lock as '核查中...' while async query is pending");
    queryingBtn.props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, 0,
      "Codex P1-12: clicking confirm while query is pending MUST be rejected with 0 gms_gms calls");
    assert.equal(mockEnv.gmsModeParamVal, "microg");

    /* Resolve query as failed -> confirm button locks as '核查失败' and still rejects click */
    releaseList(JSON.stringify({ ok: false, code: -13, error: "list_denied" }));
    await new Promise((r) => setTimeout(r, 15));
    page.updateDirtyElements();
    const failedBtn = findBtns(page._root, /^核查失败$/)[0];
    assert.ok(failedBtn, "Codex P1-12: failed query locks confirm button as '核查失败'");
    failedBtn.props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, 0,
      "Codex P1-12: failed query MUST block confirmation");
    globalThis.__mockAnCoNative.ancoListApksAsync = origListFn;
    findBtns(page._root, /^取消切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();

    /* Trigger microg -> gms with real signature metadata & missing metadata honesty */
    const savedApps = mockEnv.installedApps;
    for (const signSha256 of ["x", "", "a".repeat(64), micro + "00", micro.slice(1), google]) {
      mockEnv.installedApps = [{package:"com.google.android.gms",signSha256,signer:"microg_oss"}];
      findBtns(page._root, /^GMS$/)[0].props.onClick();
      await new Promise(r => setTimeout(r, 10));
      page.updateDirtyElements();
      assert.equal(page.__gmsPendingQueryState.get(), "failed");
      assert.ok(allTexts(page._root).some(t => t.includes("签名待核验或存在跨签风险")));
      page.confirmCrossSigGmsSwitchAsync();
      assert.equal(mockEnv.nativeCalls.filter(c => c.action === "gms_gms").length, 0);
      page.cancelCrossSigGmsSwitch();
      page.updateDirtyElements();
    }
    mockEnv.installedApps = [{package:"com.google.android.gms", signSha256:micro}];
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise(r => setTimeout(r, 15));
    page.updateDirtyElements();
    assert.equal(page.__gmsPendingQueryState.get(), "ready");
    assert.ok(allTexts(page._root).some(t => t.includes("签名核验通过")));
    mockEnv.installedApps = savedApps;

    /* P1-12 Round 4: EACCES dirReadError, incomplete list, truncated list & identityConflict ALL lock 'failed' (0 gms_gms) */
    findBtns(page._root, /^取消切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    {
      const savedListFn = globalThis.__mockAnCoNative.ancoListApksAsync;
      const savedEnable = mockEnv.paramVal;
      const savedRun = mockEnv.containerRunning;
      mockEnv.paramVal = "0";
      mockEnv.containerRunning = false;
      const badPayloads = [
        JSON.stringify({
          ok: false, action: "list_apks", code: -13, count: 0, apps: [],
          dirAbsent: false, dirReadError: true, listComplete: false,
          err: "list_apks_dir_read_failed", error: "list_apks_dir_read_failed"
        }),
        JSON.stringify({
          ok: true, action: "list_apks", code: 0, count: 0, apps: [],
          dirAbsent: false, dirReadError: false, listComplete: false, truncated: false, identityConflict: false
        }),
        JSON.stringify({
          ok: true, action: "list_apks", code: 0, count: 0, apps: [],
          dirAbsent: false, dirReadError: false, listComplete: true, truncated: true, identityConflict: false
        }),
        JSON.stringify({
          ok: true, action: "list_apks", code: 0, count: 1,
          apps: [{ package: "com.google.android.gms", signSha256: "", identityConflict: true }],
          dirAbsent: false, dirReadError: false, listComplete: false, truncated: false, identityConflict: true
        })
      ];
      const gmsBeforeDenied = mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length;
      try {
        for (const payload of badPayloads) {
          globalThis.__mockAnCoNative.ancoListApksAsync = async () => payload;
          findBtns(page._root, /^GMS$/)[0].props.onClick();
          await new Promise((r) => setTimeout(r, 15));
          page.updateDirtyElements();
          assert.equal(page.__gmsPendingQueryState.get(), "failed",
            "P1-12 EACCES/incomplete/truncated/conflict list_apks MUST lock query state to 'failed': " + payload);
          page.confirmCrossSigGmsSwitchAsync();
          await new Promise((r) => setTimeout(r, 10));
          assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, gmsBeforeDenied,
            "P1-12 failed inventory MUST block gms_gms dispatch");
          page.cancelCrossSigGmsSwitch();
          page.updateDirtyElements();
        }
      } finally {
        globalThis.__mockAnCoNative.ancoListApksAsync = savedListFn;
        mockEnv.paramVal = savedEnable;
        mockEnv.containerRunning = savedRun;
      }
      /* Re-open normal confirmation for following cancel test */
      findBtns(page._root, /^GMS$/)[0].props.onClick();
      await new Promise((r) => setTimeout(r, 15));
      page.updateDirtyElements();
    }

    /* Cancel leaves param and calls untouched */
    findBtns(page._root, /^取消切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 10));
    page.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "microg");
    assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, 0);

    /* Confirm when stop container FAILS -> MUST abort gms_gms switch! */
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();
    mockEnv.paramThrows = true;
    mockEnv.denyControl = true;
    findBtns(page._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 25));
    page.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "microg", "P1-12 failed pre-stop MUST abort GMS mode change");
    assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, 0,
      "P1-12 failed pre-stop MUST NOT invoke gms_gms");
    mockEnv.paramThrows = false;
    mockEnv.denyControl = false;

    /* P1-12 Stop convergence check: stop API succeeds, but running stays true -> MUST abort with 0 gms_gms! */
    mockEnv.paramVal = "1";
    mockEnv.containerRunning = true;
    mockEnv.stickContainerRunning = true;
    findBtns(page._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();
    findBtns(page._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 320));
    page.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "microg", "P1-12 non-converged stop (running=true) MUST abort GMS mode change");
    assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, 0,
      "P1-12 non-converged stop MUST NOT invoke gms_gms");
    assert.ok(allTexts(page._root).some((t) => t.includes("容器仍在运行中")),
      "P1-12 must surface stop convergence failure honestly");
    mockEnv.stickContainerRunning = false;

    /* Codex P1-12 Counterexample 2: param=off && active overlay=microg -> clicking GMS MUST intercept! */
    mockEnv.paramVal = "1";
    mockEnv.containerRunning = true;
    mockEnv.gmsModeParamVal = "off";
    const activeMicrogStatus = JSON.parse(mockEnv.statusJson);
    activeMicrogStatus.gmsOverlayStatus.mode = "microg";
    activeMicrogStatus.gmsOverlayStatus.active = true;
    activeMicrogStatus.gmsOverlayStatus.mount_count = 3;
    mockEnv.customStatusJson = JSON.stringify(activeMicrogStatus);

    const page2 = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page2);
    await new Promise((r) => setTimeout(r, 20));
    page2.updateDirtyElements();
    const gmsBefore = mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length;
    findBtns(page2._root, /^GMS$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    page2.updateDirtyElements();
    assert.equal(mockEnv.nativeCalls.filter((c) => c.action === "gms_gms").length, gmsBefore,
      "Codex P1-12: param=off && active=microg -> gms MUST intercept with 0 gms_gms before confirm");
    assert.ok(findBtns(page2._root, /^确认停服并切换$/).length > 0,
      "Codex P1-12: must open cross-signature confirmation panel");

    /* Confirming now stops container, verifies running=false, switches to gms, and shows one-tap start button! */
    mockEnv.customStatusJson = null;
    findBtns(page2._root, /^确认停服并切换$/)[0].props.onClick();
    await new Promise((r) => setTimeout(r, 40));
    page2.updateDirtyElements();
    assert.equal(mockEnv.gmsModeParamVal, "gms");
    assert.equal(mockEnv.containerRunning, false);
    const startOverlayBtn = findBtns(page2._root, /^启动容器以使覆层生效$/)[0];
    assert.ok(startOverlayBtn && startOverlayBtn.props.visibility === Visibility.Visible,
      "P1-12 stopped-state switch MUST present one-tap '启动容器以使覆层生效' action");
    mockEnv.fusionEnabled = true;
    startOverlayBtn.props.onClick();
    await new Promise((r) => setTimeout(r, 25));
    page2.updateDirtyElements();
    assert.equal(mockEnv.paramVal, "1", "One-tap start overlay button must start container");

    page2.aboutToBeDeleted();
    page.aboutToBeDeleted();
  });

  await test("TS13_P1_19_INSTALL_SHEET_PER_REQUEST_ISOLATION", async () => {
    const busMod = await import(pathToFileURL(path.join(ETS_DIR, "model/InstallUriBus.ts")).href);
    const abilityMod = await import(pathToFileURL(path.join(ETS_DIR, "entryability/PackageDirectInstallAbility.ts")).href);
    const sheetMod = await import(pathToFileURL(path.join(ETS_DIR, "pages/InstallSheet.ts")).href);

    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;

    /* 1. Codex P1-19 exact production counterexample:
     *    Ability A (a.apk) -> Ability B (b.apk) -> zero-arg registered route factory Sheet A -> Sheet B! */
    const sheetFactory = mockEnv.namedRouteFactories.get("pages/InstallSheet");
    assert.equal(typeof sheetFactory, "function", "InstallSheet must register production named route factory");

    const abA = new abilityMod.default();
    abA.onCreate({
      uri: "/storage/Users/currentUser/Download/a.apk",
      parameters: { "ohos.aafwk.param.callerBundleName": "com.ohos.filemanager", displayName: "a.apk" }
    }, {});
    const abB = new abilityMod.default();
    abB.onCreate({
      uri: "/storage/Users/currentUser/Download/b.apk",
      parameters: { "ohos.aafwk.param.callerBundleName": "com.ohos.browser", displayName: "b.apk" }
    }, {});
    const reqA = abA.getBoundRequestId();
    const reqB = abB.getBoundRequestId();
    assert.notEqual(reqA, reqB, "Ability A & B must get distinct requestIds");

    /* Create Sheet A and Sheet B using the EXACT zero-arg production factory! */
    const sheetA = sheetFactory();
    renderInitial(sheetA);
    const sheetB = sheetFactory();
    renderInitial(sheetB);
    assert.equal(sheetA.getBoundRequestId(), reqA, "Codex P1-19: Sheet A must bind pkg-req-A, NEVER pkg-req-B");
    assert.equal(sheetA.getBoundUri(), "/storage/Users/currentUser/Download/a.apk");
    assert.equal(sheetB.getBoundRequestId(), reqB, "Codex P1-19: Sheet B must bind pkg-req-B");
    assert.equal(sheetB.getBoundUri(), "/storage/Users/currentUser/Download/b.apk");

    /* Spurious third Sheet C cannot claim already-claimed requests */
    const sheetC = sheetFactory();
    renderInitial(sheetC);
    assert.equal(sheetC.getBoundRequestId(), "", "Unclaimed queue empty -> Sheet C binds nothing");
    findBtns(sheetC._root, "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").length, 0,
      "Unbound Sheet C confirm MUST be rejected Fail-Closed");

    /* Confirm Sheet A then Sheet B -> installs a.apk and b.apk strictly once each */
    findBtns(sheetA._root, "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    sheetA.updateDirtyElements();
    findBtns(sheetB._root, "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    sheetB.updateDirtyElements();
    const instCalls1 = mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync");
    assert.deepEqual(
      instCalls1.map((c) => c.path),
      ["/storage/Users/currentUser/Download/a.apk", "/storage/Users/currentUser/Download/b.apk"],
      "Codex P1-19: Sheet A & Sheet B MUST install a.apk and b.apk with 0 cross-binding!"
    );

    /* Duplicate submission on already-completed Sheet A MUST be rejected! (Primary button now shows 完成) */
    findBtns(sheetA._root, "完成")[0].props.onClick();
    sheetA.confirmInstallAsync();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").length, 2,
      "P1-19 duplicate submit on completed request MUST be rejected");
    assert.equal(busMod.beginInstallRequestSubmission(reqA).ok, false,
      "P1-19 beginInstallRequestSubmission rejects completed request");

    sheetA.aboutToBeDeleted();
    sheetB.aboutToBeDeleted();
    sheetC.aboutToBeDeleted();
    abA.onDestroy();
    abB.onDestroy();

    /* 2. Per-Ability LocalStorage reverse-order window creation (Sheet D loads before Sheet C!) */
    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;
    const abC = new abilityMod.default();
    abC.onCreate({ uri: "/storage/Users/currentUser/Download/c.apk", parameters: { displayName: "c.apk" } }, {});
    let storageC = null;
    abC.onWindowStageCreate({ getMainWindow() {}, loadContent(_p, ls) { storageC = ls; } });

    const abD = new abilityMod.default();
    abD.onCreate({ uri: "/storage/Users/currentUser/Download/d.apk", parameters: { displayName: "d.apk" } }, {});
    let storageD = null;
    abD.onWindowStageCreate({ getMainWindow() {}, loadContent(_p, ls) { storageD = ls; } });

    assert.ok(storageC && storageD && storageC !== storageD, "Each Ability passes its own isolated LocalStorage");
    const sheetD = sheetFactory(storageD);
    renderInitial(sheetD);
    const sheetC2 = sheetFactory(storageC);
    renderInitial(sheetC2);
    assert.equal(sheetD.getBoundUri(), "/storage/Users/currentUser/Download/d.apk",
      "P1-19 LocalStorage binds Sheet D to d.apk even when created before Sheet C");
    assert.equal(sheetC2.getBoundUri(), "/storage/Users/currentUser/Download/c.apk",
      "P1-19 LocalStorage binds Sheet C to c.apk without cross-binding");

    /* Rapid onNewWant on abC before Sheet C confirms MUST NOT hijack Sheet C */
    abC.onNewWant({ uri: "/storage/Users/currentUser/Download/evil_overwrite.apk", parameters: { displayName: "evil_overwrite.apk" } }, {});
    findBtns(sheetC2._root, "安装")[0].props.onClick();
    await new Promise((r) => setTimeout(r, 20));
    const instCalls2 = mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync");
    assert.equal(instCalls2.length, 1);
    assert.equal(instCalls2[0].path, "/storage/Users/currentUser/Download/c.apk",
      "P1-19 onNewWant MUST NOT hijack already-bound Sheet C");

    /* Explicitly cancelled sheet (or destroyed owning Ability) cannot be submitted afterwards */
    const reqD = sheetD.getBoundRequestId();
    sheetD.cancelInstall();
    assert.equal(busMod.getInstallRequest(reqD).status, "cancelled");
    assert.equal(busMod.beginInstallRequestSubmission(reqD).ok, false,
      "P1-19 cancelled request rejects submission Fail-Closed");
    sheetD.aboutToBeDeleted();

    sheetC2.aboutToBeDeleted();
    abC.onDestroy();
    abD.onDestroy();
    assert.equal(busMod.getPendingInstallUri(), "");
    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;
    const make = name => {
      const a = new abilityMod.default();
      a.onCreate({uri:"/storage/Users/currentUser/Download/" + name + ".apk"}, {});
      return a;
    };
    const dead = make("a"), old = dead.getBoundRequestId(), stale = dead.getLocalStorage();
    dead.onDestroy();
    assert.equal(busMod.getInstallRequest(old), undefined);
    const live = make("b");
    assert.notEqual(stale.get("abilityInstanceId"), live.getLocalStorage().get("abilityInstanceId"));
    assert.equal(sheetFactory(stale).getBoundRequestId(), "");
    const liveSheet = sheetFactory();
    assert.equal(liveSheet.getBoundRequestId(), live.getBoundRequestId());
    liveSheet.confirmInstallAsync();
    liveSheet.confirmInstallAsync();
    await new Promise(r => setTimeout(r, 15));
    assert.deepEqual(mockEnv.nativeCalls.filter(c => c.fn === "ancoInstallApkAsync").map(c => c.path),
      ["/storage/Users/currentUser/Download/b.apk"]);
    const replaced = make("old"), oldId = replaced.getBoundRequestId(), store = replaced.getLocalStorage();
    const other = make("other");
    replaced.onNewWant({uri:"/storage/Users/currentUser/Download/new.apk"}, {});
    const freshId = replaced.getBoundRequestId();
    assert.equal(busMod.getInstallRequest(oldId), undefined);
    assert.equal(store.get("boundInstallRequestId"), freshId);
    assert.equal(busMod.claimPendingRequest(freshId, other.abilityInstanceId), undefined);
    const stage = { getMainWindow() {}, loadContent(_p, ls) { assert.equal(ls.get("boundInstallRequestId"), freshId); } };
    replaced.onWindowStageCreate(stage);
    store.setOrCreate("boundInstallRequestId", "");
    replaced.onWindowStageCreate(stage);
    assert.match(sheetFactory(store).getBoundUri(), /new[.]apk$/);
    assert.equal(sheetFactory(store).getBoundRequestId(), "");
    assert.match(sheetFactory().getBoundUri(), /other[.]apk$/);
    assert.equal(sheetFactory().getBoundRequestId(), "");
    for (const ab of [live, replaced, other]) ab.onDestroy();

    /* P1-19 Round 4 (a): Async loadContent failure ({code:1}) revokes A's unclaimed request so Sheet B NEVER installs a.apk */
    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;
    const abFailA = make("a");
    let cbFailA = null;
    abFailA.onWindowStageCreate({
      getMainWindow() {},
      loadContent(_p, _ls, cb) { cbFailA = cb; }
    });
    assert.equal(typeof cbFailA, "function");
    cbFailA({ code: 1 });
    assert.equal(abFailA.getBoundRequestId(), "", "Async loadContent error must clear activeRequestId");
    const abGoodB = make("b");
    const sheetGoodB = sheetFactory();
    assert.equal(sheetGoodB.getBoundRequestId(), abGoodB.getBoundRequestId(),
      "P1-19 zero-arg Sheet B MUST bind b.apk after A's async loadContent failure");
    assert.equal(sheetGoodB.getBoundUri(), "/storage/Users/currentUser/Download/b.apk");
    sheetGoodB.confirmInstallAsync();
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(
      mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").map((c) => c.path),
      ["/storage/Users/currentUser/Download/b.apk"]
    );
    sheetGoodB.aboutToBeDeleted();
    abFailA.onDestroy();
    abGoodB.onDestroy();

    /* P1-19 Round 4 (b): Stale loadContent failure callback MUST NOT revoke newer onNewWant request */
    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;
    const abStale = make("stale_old");
    let staleCb = null;
    abStale.onWindowStageCreate({
      getMainWindow() {},
      loadContent(_p, _ls, cb) { staleCb = cb; }
    });
    abStale.onNewWant({ uri: "/storage/Users/currentUser/Download/fresh_new.apk" }, {});
    const freshWantId = abStale.getBoundRequestId();
    staleCb({ code: 1 });
    assert.equal(abStale.getBoundRequestId(), freshWantId, "Stale loadContent error MUST NOT clear new onNewWant request");
    assert.ok(busMod.getInstallRequest(freshWantId), "Stale loadContent error MUST NOT revoke fresh request");
    const freshSheet = sheetFactory(abStale.getLocalStorage());
    assert.equal(freshSheet.getBoundUri(), "/storage/Users/currentUser/Download/fresh_new.apk");
    freshSheet.aboutToBeDeleted();
    abStale.onDestroy();

    /* P1-19 Round 4 (c): Window recreation while previous Sheet kept claimed state recovers URI & allows single submit */
    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;
    const abRec1 = make("recreate_claimed");
    let lsRec1 = null;
    abRec1.onWindowStageCreate({ getMainWindow() {}, loadContent(_p, ls) { lsRec1 = ls; } });
    const shRec1Old = sheetFactory(lsRec1);
    assert.equal(shRec1Old.getBoundUri(), "/storage/Users/currentUser/Download/recreate_claimed.apk");
    /* Recreate window WITHOUT destroying old sheet first */
    let lsRec1New = null;
    abRec1.onWindowStageCreate({ getMainWindow() {}, loadContent(_p, ls) { lsRec1New = ls; } });
    const shRec1New = sheetFactory(lsRec1New);
    assert.equal(shRec1New.getBoundUri(), "/storage/Users/currentUser/Download/recreate_claimed.apk",
      "P1-19 same-Ability window recreation MUST restore claimed uncommitted request URI");
    shRec1New.confirmInstallAsync();
    shRec1New.confirmInstallAsync();
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(
      mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").map((c) => c.path),
      ["/storage/Users/currentUser/Download/recreate_claimed.apk"]
    );
    shRec1Old.aboutToBeDeleted();
    shRec1New.aboutToBeDeleted();
    abRec1.onDestroy();

    /* P1-19 Round 4 (d): Old Sheet aboutToDisappear + aboutToBeDeleted before window recreation recovers URI
     * without letting unrelated zero-arg sheets steal it, and still enforces single submission! */
    busMod.resetInstallRequestsForTest();
    mockEnv.nativeCalls.length = 0;
    const abRec2 = make("recreate_disappear");
    let lsRec2 = null;
    abRec2.onWindowStageCreate({ getMainWindow() {}, loadContent(_p, ls) { lsRec2 = ls; } });
    const shRec2Old = sheetFactory(lsRec2);
    assert.equal(shRec2Old.getBoundUri(), "/storage/Users/currentUser/Download/recreate_disappear.apk");
    shRec2Old.aboutToDisappear();
    shRec2Old.aboutToBeDeleted();
    /* Unrelated zero-arg sheet MUST NOT steal detached request */
    const thiefSheet = sheetFactory();
    assert.equal(thiefSheet.getBoundRequestId(), "", "Detached claimed request MUST NOT return to global zero-arg FIFO");
    thiefSheet.aboutToBeDeleted();
    /* Same Ability recreates window and hands over original URI */
    let lsRec2New = null;
    abRec2.onWindowStageCreate({ getMainWindow() {}, loadContent(_p, ls) { lsRec2New = ls; } });
    const shRec2New = sheetFactory(lsRec2New);
    assert.equal(shRec2New.getBoundUri(), "/storage/Users/currentUser/Download/recreate_disappear.apk",
      "P1-19 window recreation after aboutToDisappear/aboutToBeDeleted MUST restore URI");
    shRec2New.confirmInstallAsync();
    await new Promise((r) => setTimeout(r, 15));
    shRec2New.confirmInstallAsync();
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(
      mockEnv.nativeCalls.filter((c) => c.fn === "ancoInstallApkAsync").map((c) => c.path),
      ["/storage/Users/currentUser/Download/recreate_disappear.apk"],
      "P1-19 recreated sheet MUST commit exactly once"
    );
    shRec2New.aboutToBeDeleted();
    abRec2.onDestroy();
  });

  await test("TS14_P1_20_P1_22_HONEST_RECEIPT_AND_TRANSFER_APK_PROBE", async () => {
    assert.equal(ancoBridgeMod.ANCO_MAX_APK_BYTES, 4293918720, "P1-20 TS constant == 4095 MiB");
    const br = new ancoBridgeMod.AnCoBridge();

    /* 1. Container not running returns explicit errorCode & actionable message */
    const origInst = globalThis.__mockAnCoNative.ancoInstallApkAsync;
    globalThis.__mockAnCoNative.ancoInstallApkAsync = async () => JSON.stringify({
      ok: false, code: -19, errorCode: "CONTAINER_NOT_RUNNING", containerNotRunning: true,
      message: "CONTAINER_NOT_RUNNING: 安卓方案容器未启动"
    });
    const stoppedRes = await br.installApkAsync("/storage/Users/currentUser/Download/a.apk");
    assert.equal(stoppedRes.ok, false);
    assert.equal(stoppedRes.code, -19);
    assert.equal(stoppedRes.containerNotRunning, true);
    assert.equal(stoppedRes.errorCode, "CONTAINER_NOT_RUNNING");
    assert.ok(stoppedRes.message.includes("容器未启动"));

    /* 2. P1-22: Honest pending_bms_sync + record/cleanup warning propagation + freezerLeaseAcquired=false preserved */
    globalThis.__mockAnCoNative.ancoInstallApkAsync = async () => JSON.stringify({
      ok: true, code: 0, message: "INSTALL_OK kind=5 id=com.demo.honest pms=1 unfrozen=1 freezer_lease=0 rec_written=0 cleaned=0 bms_sync=pending_bms_sync sa66816=0 warnings=1",
      installDetail: {
        freezerUnfrozen: true, freezerLeaseAcquired: false, containerRunning: true, pmsInstalled: true,
        installedRecordWritten: false, stagingCleaned: false,
        bmsSyncState: "pending_bms_sync", sa66816Synced: false, hasWarnings: true,
        cleanupError: "rmdir_enotempty"
      }
    });
    const honestRes = await br.installApkAsync("/storage/Users/currentUser/Download/a.apk");
    assert.equal(honestRes.ok, true);
    assert.equal(honestRes.installDetail.freezerUnfrozen, true);
    assert.equal(honestRes.installDetail.freezerLeaseAcquired, false, "P1-22 freezerLeaseAcquired=false MUST NOT be overwritten to true");
    assert.equal(honestRes.installDetail.bmsSyncState, "pending_bms_sync");
    assert.equal(honestRes.installDetail.sa66816Synced, false);
    assert.equal(honestRes.installDetail.installedRecordWritten, false);
    assert.equal(honestRes.installDetail.stagingCleaned, false);
    assert.equal(honestRes.installDetail.cleanupError, "rmdir_enotempty");
    assert.ok(honestRes.message.includes("桌面图标正在同步") && !honestRes.message.includes("pending_bms_sync"),
      "Must report pending icon sync honestly without raw pending_bms_sync token");
    assert.ok(!honestRes.message.includes("已同步 SA 66816"), "Must NOT fabricate SA 66816 sync");
    assert.ok(honestRes.message.includes("本地安装记录未落盘") && honestRes.message.includes("暂存文件清理未完成") &&
      !honestRes.message.includes("rmdir_enotempty"),
      "Must surface record write & clean user-facing cleanup warning without raw errno");

    /* 2B. Codex P1-22 Counterexample: missing installDetail -> Fail-Closed ok=false! */
    globalThis.__mockAnCoNative.ancoInstallApkAsync = async () => JSON.stringify({
      ok: true, code: 0, message: "OK without structured detail"
    });
    const noDetailRes = await br.installApkAsync("/storage/Users/currentUser/Download/a.apk");
    assert.equal(noDetailRes.ok, false, "Codex P1-22: missing installDetail MUST Fail-Closed");
    assert.equal(noDetailRes.code, -74);
    assert.equal(noDetailRes.errorCode, "MISSING_INSTALL_DETAIL");

    /* 2C. Codex P1-22 Counterexample: injected pmsInstalled=false with ok=true -> Fail-Closed ok=false! */
    globalThis.__mockAnCoNative.ancoInstallApkAsync = async () => JSON.stringify({
      ok: true, code: 0, message: "fake ok",
      installDetail: {
        freezerUnfrozen: false, freezerLeaseAcquired: false, containerRunning: true,
        pmsInstalled: false, installedRecordWritten: false, stagingCleaned: true,
        bmsSyncState: "pending_bms_sync", sa66816Synced: false, hasWarnings: false, cleanupError: ""
      }
    });
    const pmsFalseRes = await br.installApkAsync("/storage/Users/currentUser/Download/a.apk");
    assert.equal(pmsFalseRes.ok, false, "Codex P1-22: pmsInstalled=false MUST return ok=false");
    assert.equal(pmsFalseRes.errorCode, "PMS_INSTALL_UNCONFIRMED");
    assert.ok(!pmsFalseRes.message.includes("容器内 PMS 安装完成"), "Must NOT display PMS install complete when pmsInstalled=false");

    /* 2D. Codex P1-22 Counterexample: failed install carries cleanupError & stagingCleaned=false */
    globalThis.__mockAnCoNative.ancoInstallApkAsync = async () => JSON.stringify({
      ok: false, code: -5, errorCode: "INSTALL_FAILED", message: "pm install failed",
      installDetail: {
        freezerUnfrozen: false, freezerLeaseAcquired: false, containerRunning: true,
        pmsInstalled: false, installedRecordWritten: false, stagingCleaned: false,
        bmsSyncState: "not_synced", sa66816Synced: false, hasWarnings: true,
        cleanupError: "stage_unlink_eacces"
      }
    });
    const failCleanRes = await br.installApkAsync("/storage/Users/currentUser/Download/a.apk");
    assert.equal(failCleanRes.ok, false);
    assert.ok(failCleanRes.installDetail && failCleanRes.installDetail.stagingCleaned === false);
    assert.equal(failCleanRes.installDetail.cleanupError, "stage_unlink_eacces");
    assert.ok(failCleanRes.message.includes("临时文件尚未完全清理") &&
      !failCleanRes.message.includes("stage_unlink_eacces"),
      "Failure message must surface clean user-facing cleanup warning without raw errno");
    globalThis.__mockAnCoNative.ancoInstallApkAsync = origInst;

    /* 3. Native TransferApk isolated probe (.d.ts & isolated method; default route stays streaming) */
    const dtsTxt = fs.readFileSync(path.resolve(ETS_DIR, "../types/ohos.hmos_fusion_manager_napi.d.ts"), "utf8");
    assert.ok(dtsTxt.includes("transferApk?(") && dtsTxt.includes("transferApkV2?(") &&
              dtsTxt.includes("fileFd: number") && dtsTxt.includes("cloudProfileFd?: number"),
              "11.4 .d.ts must declare transferApk, transferApkV2 and TransferApkFileInfo");

    mockEnv.fusionEnabled = false;
    mockEnv.fusionOverrides = null;
    const capOff = br.probeNativeTransferApkCapability();
    assert.equal(capOff.available, false);
    assert.equal(capOff.productionDefaultRoute, "opt1_streaming_pkg_ctl");

    const transferCalls = [];
    mockEnv.fusionOverrides = {
      transferApk(fi, cb) {
        transferCalls.push({ fn: "transferApk", fi });
        setTimeout(() => cb(0), 5);
        return 0;
      },
      transferApkV2(fi, extra, cb) {
        transferCalls.push({ fn: "transferApkV2", fi, extra });
        setTimeout(() => cb(0), 5);
        return 0;
      }
    };
    const capOn = br.probeNativeTransferApkCapability();
    assert.equal(capOn.available, true);
    assert.equal(capOn.hasTransferApk, true);
    assert.equal(capOn.hasTransferApkV2, true);
    assert.equal(capOn.productionDefaultRoute, "opt1_streaming_pkg_ctl");

    const badFdRes = await br.invokeNativeTransferApkProbeAsync({ uuid: "u1", fileFd: -1 });
    assert.equal(badFdRes.ok, false);
    assert.equal(badFdRes.code, -9);

    const v1Res = await br.invokeNativeTransferApkProbeAsync({ uuid: "uuid-1", fileFd: 12 });
    assert.equal(v1Res.ok, true);
    assert.equal(v1Res.via, "hmos_fusion_transferApk");

    const v2Res = await br.invokeNativeTransferApkProbeAsync({ uuid: "uuid-2", fileFd: 15, cloudProfileFd: 16 }, "extra_tag");
    assert.equal(v2Res.ok, true);
    assert.equal(v2Res.via, "hmos_fusion_transferApkV2");
    assert.equal(transferCalls[1].extra, "extra_tag");

    /* Invalid callback code -> Fail-Closed */
    mockEnv.fusionOverrides = {
      transferApk(_fi, cb) { setTimeout(() => cb(undefined), 5); return 0; }
    };
    const badCbRes = await br.invokeNativeTransferApkProbeAsync({ uuid: "uuid-3", fileFd: 17 });
    assert.equal(badCbRes.ok, false);
    assert.equal(badCbRes.code, -74);
    mockEnv.fusionOverrides = null;
  });

  await test("TS15_T5_ANCO_PRESTART_BARRIER_CONVERGENCE", async () => {
    const br = new ancoBridgeMod.AnCoBridge();
    const origGetSync = globalThis.__mockSysParam.getSync;
    const origGetStatus = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    let pollIdx = 0;
    mockEnv.paramVal = "0";
    mockEnv.fusionEnabled = true;
    mockEnv.containerRunning = false;
    mockEnv.preparedAt = 1;
    mockEnv.customStatusJson = null;
    mockEnv.fusionRunningStatus = 1;
    mockEnv.fusionCalls.length = 0;
    globalThis.__mockSysParam.getSync = (k, defVal) => {
      if (k === "dijun.anco_native.active") return "1";
      if (k === "hmos_fusion_mgr.ctl.prestart") return "true";
      if (k === "virt_service.rgm_state.rgm_hmos") return pollIdx < 2 ? "starting" : "stopped";
      return origGetSync(k, defVal);
    };
    globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
      pollIdx += 1;
      const base = JSON.parse(mockEnv.statusJson);
      if (pollIdx === 1) {
        /* Initial baseline read before enable=1 */
        base.nativeStatusMtimeMs = 1;
        base.nativeStatus.action = "stop";
        base.nativeStatus.running = false;
        return JSON.stringify(base);
      }
      if (pollIdx === 2) {
        /* ctl_start still initializing isulad.sock */
        base.nativeStatusMtimeMs = Date.now();
        base.nativeStatus.action = "sync_config_cache";
        base.nativeStatus.running = false;
        base.nativeStatus.container_alive = false;
        base.nativeStatus.boot_completed = false;
        base.nativeStatus.container_status = "STOPPED";
        base.nativeStatus.config_cache_synced = true;
        base.nativeStatus.isulad_running = false;
        return JSON.stringify(base);
      }
      /* Poll 3: isulad & config_cache converged */
      base.nativeStatusMtimeMs = Date.now();
      base.nativeStatus.action = "sync_config_cache";
      base.nativeStatus.running = false;
      base.nativeStatus.container_alive = false;
      base.nativeStatus.boot_completed = false;
      base.nativeStatus.container_status = "STOPPED";
      base.nativeStatus.config_cache_synced = true;
      base.nativeStatus.isulad_running = true;
      base.nativeStatus.s3_sync_prepared = true;
      return JSON.stringify(base);
    };
    try {
      const res = await br.setContainerEnableAsync(true);
      assert.equal(res.ok, true, `Expected bounded prestart convergence to succeed, got: ${JSON.stringify(res)}`);
      assert.ok(pollIdx >= 3, `Expected >=3 status reads (baseline + transitional + converged), got ${pollIdx}`);
      assert.equal(mockEnv.paramVal, "1", "Enable param must remain 1 (no snapback)");
      assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 1,
        "Must call startContainer once after prestart/isulad converges");
    } finally {
      globalThis.__mockSysParam.getSync = origGetSync;
      globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
    }
  });

  await test("TS15b_T5_ANCO_STALE_FAILED_RECEIPT_CONVERGENCE", async () => {
    const br = new ancoBridgeMod.AnCoBridge();
    const origGetSync = globalThis.__mockSysParam.getSync;
    const origGetStatus = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    let pollIdx = 0;
    const staleMtime = Date.now() - 5000;
    mockEnv.paramVal = "0";
    mockEnv.fusionEnabled = true;
    mockEnv.containerRunning = false;
    mockEnv.preparedAt = staleMtime;
    mockEnv.customStatusJson = null;
    mockEnv.fusionRunningStatus = 1;
    mockEnv.fusionCalls.length = 0;
    globalThis.__mockSysParam.getSync = (k, defVal) => {
      if (k === "dijun.anco_native.active") return "1";
      if (k === "hmos_fusion_mgr.ctl.prestart") return "true";
      if (k === "virt_service.rgm_state.rgm_hmos") return pollIdx < 3 ? "starting" : "stopped";
      return origGetSync(k, defVal);
    };
    globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
      pollIdx += 1;
      const base = JSON.parse(mockEnv.statusJson);
      if (pollIdx <= 2) {
        /* Poll 1 (baseline before enable) & Poll 2 (before prestart overwrote receipt):
         * stale failed receipt (ok=false, err='prev_stop_err', action='stop_sa_idle') MUST be retried,
         * never prematurely snap back before prestart writes fresh receipt! */
        base.nativeStatusMtimeMs = staleMtime;
        base.nativeStatus.ok = false;
        base.nativeStatus.err = "prev_stop_err";
        base.nativeStatus.action = "stop_sa_idle";
        base.nativeStatus.running = false;
        return JSON.stringify(base);
      }
      /* Poll 3: prestart overwrote receipt with fresh converged status */
      base.nativeStatusMtimeMs = Date.now();
      base.nativeStatus.ok = true;
      base.nativeStatus.err = "";
      base.nativeStatus.action = "sync_config_cache";
      base.nativeStatus.running = false;
      base.nativeStatus.container_alive = false;
      base.nativeStatus.boot_completed = false;
      base.nativeStatus.container_status = "STOPPED";
      base.nativeStatus.config_cache_synced = true;
      base.nativeStatus.isulad_running = true;
      base.nativeStatus.s3_sync_prepared = true;
      return JSON.stringify(base);
    };
    try {
      const res = await br.setContainerEnableAsync(true);
      assert.equal(res.ok, true, `Stale failed receipt should converge once prestart refreshes, got: ${JSON.stringify(res)}`);
      assert.ok(pollIdx >= 3, `Expected >=3 reads across stale failed receipt, got ${pollIdx}`);
      assert.equal(mockEnv.paramVal, "1", "Enable param must remain 1 (no premature snapback)");
    } finally {
      globalThis.__mockSysParam.getSync = origGetSync;
      globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
    }
  });

  await test("TS15c_T5_ANCO_FRESH_FAILED_RECEIPT_FAIL_CLOSED", async () => {
    const br = new ancoBridgeMod.AnCoBridge();
    const origGetSync = globalThis.__mockSysParam.getSync;
    const origGetStatus = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    let pollIdx = 0;
    const baseMtime = Date.now() - 5000;
    mockEnv.paramVal = "0";
    mockEnv.fusionEnabled = true;
    mockEnv.containerRunning = false;
    mockEnv.preparedAt = baseMtime;
    mockEnv.customStatusJson = null;
    mockEnv.fusionRunningStatus = 1;
    mockEnv.fusionCalls.length = 0;
    globalThis.__mockSysParam.getSync = (k, defVal) => {
      if (k === "dijun.anco_native.active") return "1";
      if (k === "hmos_fusion_mgr.ctl.prestart") return "true";
      return origGetSync(k, defVal);
    };
    globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
      pollIdx += 1;
      const base = JSON.parse(mockEnv.statusJson);
      if (pollIdx === 1) {
        base.nativeStatusMtimeMs = baseMtime;
        base.nativeStatus.action = "stop";
        base.nativeStatus.running = false;
        return JSON.stringify(base);
      }
      /* Fresh receipt from THIS transaction reporting explicit failure -> immediate Fail-Closed */
      base.nativeStatusMtimeMs = Date.now() + 5;
      base.nativeStatus.ok = false;
      base.nativeStatus.err = "isulad_fatal_err";
      base.nativeStatus.action = "sync_config_cache";
      return JSON.stringify(base);
    };
    try {
      const res = await br.setContainerEnableAsync(true);
      assert.equal(res.ok, false, "Fresh failed receipt must fail-closed immediately");
      assert.equal(res.code, -5, `Expected -5 for fresh ok=false receipt, got ${res.code}`);
      assert.equal(pollIdx, 2, `Fresh failure must NOT retry needlessly, got pollIdx=${pollIdx}`);
    } finally {
      globalThis.__mockSysParam.getSync = origGetSync;
      globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
    }
  });

  await test("TS16_B000045_R2_P05A_1013_RECOVERY_AND_P05B_UI_ISOLATION", async () => {
    const br = new ancoBridgeMod.AnCoBridge();
    const origGetSync = globalThis.__mockSysParam.getSync;
    const origGetStatus = globalThis.__mockAnCoNative.ancoGetStatusAsync;
    const origSetSync = globalThis.__mockSysParam.setSync;

    /* 0. P1-1 Negative: Genuine restart_device=true WITHOUT image_damaged on Gate E cold boot
     *    (isulad_running=false, p06_runtime_dir_state=missing_dirs_or_link) MUST stay Fail-Closed 1013
     *    and NEVER write persist.dijun.anco_native.enable=1 (zero dirty write to support_hmos)! */
    let rdVal = "true";
    let imgDmgVal = "";
    let cacheReadyVal = "0";
    let rpVal = "0";
    let ctlStateVal = "false";
    let ctlPrestartVal = "false";
    let nativeActiveVal = "0";
    let stopFailedVal = "0";
    let rgmStateVal = "stopped";
    let enableWriteCount = 0;
    const baseMtime = Date.now() - 4000;

    mockEnv.paramVal = "0";
    mockEnv.fusionEnabled = true;
    mockEnv.containerRunning = false;
    mockEnv.fusionRunningStatus = 1;
    mockEnv.fusionEnvState = 2;
    mockEnv.fusionPrepareRc = 0;
    mockEnv.fusionStartRc = 0;
    mockEnv.fusionCalls.length = 0;
    mockEnv.customStatusJson = null;

    globalThis.__mockSysParam.getSync = (k, defVal) => {
      if (k === "hmos_fusion_mgr.ctl.restart_device") return rdVal;
      if (k === "persist.hmos_fusion_mgr.image_damaged") return imgDmgVal;
      if (k === "dijun.anco_native.cache_ready") return cacheReadyVal;
      if (k === "dijun.anco_native.restart_phase") return rpVal;
      if (k === "hmos_fusion_mgr.ctl.state") return ctlStateVal;
      if (k === "hmos_fusion_mgr.ctl.prestart") return ctlPrestartVal;
      if (k === "dijun.anco_native.active") return nativeActiveVal;
      if (k === "dijun.anco_native.stop_failed") return stopFailedVal;
      if (k === "virt_service.rgm_state.rgm_hmos") return rgmStateVal;
      return origGetSync(k, defVal);
    };
    globalThis.__mockSysParam.setSync = (k, v) => {
      if (k === "persist.dijun.anco_native.enable") enableWriteCount += 1;
      origSetSync(k, v);
    };
    globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
      const base = JSON.parse(mockEnv.statusJson);
      base.nativeStatusMtimeMs = baseMtime;
      base.nativeStatus.ok = true;
      base.nativeStatus.err = "";
      base.nativeStatus.action = "stop";
      base.nativeStatus.running = false;
      base.nativeStatus.container_alive = false;
      base.nativeStatus.boot_completed = false;
      base.nativeStatus.container_pid = 0;
      base.nativeStatus.container_status = "stopped";
      base.nativeStatus.param_state = "stopped";
      base.nativeStatus.lifecycle_state = "stopped";
      base.nativeStatus.isulad_running = false;
      base.nativeStatus.broker_running = false;
      base.nativeStatus.p06_runtime_dir_state = "missing_dirs_or_link";
      base.nativeStatus.isula_var_link_state = "missing";
      return JSON.stringify(base);
    };

    try {
      for (const noDmg of ["", "false", "0"]) {
        imgDmgVal = noDmg;
        enableWriteCount = 0;
        mockEnv.paramVal = "0";
        mockEnv.fusionCalls.length = 0;
        const resNoDmg = await br.setContainerEnableAsync(true);
        assert.equal(resNoDmg.ok, false, `P1-1: restart_device=true with image_damaged=${JSON.stringify(noDmg)} MUST fail-closed`);
        assert.equal(resNoDmg.code, 1013, `P1-1: expected 1013 without image_damaged, got ${resNoDmg.code}`);
        assert.equal(enableWriteCount, 0, `P1-1: MUST NOT write enable=1 when image_damaged=${JSON.stringify(noDmg)}`);
        assert.equal(mockEnv.paramVal, "0");
      }

      /* 1. P0-5a + P0-2 Real-Timing Race Adversarial Test:
       *    Simulates exact dijun-anco-opt1-ctl.sh --start sequence:
       *      - Phase 1 (t=0..180ms after enable=1): clear_stale_unready clears restart_device=false
       *        & image_damaged=false, while sync_config_cache emits rp=6 (quiescing hfm), cache_ready=0,
       *        p06 still unhealed, isulad_running=false!
       *      - Phase 2 (t=180..360ms): p06 healed, rp=3, cache_ready=1, config_cache_synced=true,
       *        BUT isulad_running is still false!
       *      - Phase 3 (t>=360ms): wait_isulad_ready completes -> isulad_running=true + fresh prepare_env receipt!
       *    prepareEnvAsync MUST NOT be invoked during Phase 1 or Phase 2 (zero ENOENT / rp=6 race)! */
      rdVal = "true";
      imgDmgVal = "true";
      cacheReadyVal = "0";
      rpVal = "0";
      ctlStateVal = "false";
      ctlPrestartVal = "false";
      nativeActiveVal = "0";
      stopFailedVal = "0";
      rgmStateVal = "stopped";
      let phase = 0;
      let enableWritten = false;
      let prepareObservedPhase = -1;
      let prepareObservedCacheReady = "";
      let prepareObservedRp = "";
      let phase1Polls = 0;
      let phase2Polls = 0;
      mockEnv.paramVal = "0";
      mockEnv.fusionCalls.length = 0;

      mockEnv.fusionOverrides = {
        prepareEnvAsync: async () => {
          prepareObservedPhase = phase;
          prepareObservedCacheReady = cacheReadyVal;
          prepareObservedRp = rpVal;
          mockEnv.preparedAt = Date.now();
          return 0;
        }
      };
      globalThis.__mockSysParam.setSync = (k, v) => {
        origSetSync(k, v);
        if (k === "persist.dijun.anco_native.enable" && v === "1") {
          enableWritten = true;
          nativeActiveVal = "1";
          ctlPrestartVal = "true";
          /* Phase 1: restart_device cleared early, rp=6 quiescing, cache_ready=0, isulad still down */
          phase = 1;
          rdVal = "false";
          imgDmgVal = "false";
          rpVal = "6";
          cacheReadyVal = "0";
          setTimeout(() => {
            /* Phase 2: p06 healed & cache_ready=1, rp=3, but isulad not yet ready */
            phase = 2;
            rpVal = "3";
            cacheReadyVal = "1";
          }, 180);
          setTimeout(() => {
            /* Phase 3: isulad_running=true + fresh prepare_env receipt */
            phase = 3;
            rpVal = "0";
          }, 360);
        }
      };
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        if (!enableWritten) {
          base.nativeStatusMtimeMs = baseMtime;
          base.nativeStatus.ok = true;
          base.nativeStatus.err = "";
          base.nativeStatus.action = "stop";
          base.nativeStatus.running = false;
          base.nativeStatus.container_alive = false;
          base.nativeStatus.boot_completed = false;
          base.nativeStatus.container_pid = 0;
          base.nativeStatus.container_status = "stopped";
          base.nativeStatus.param_state = "stopped";
          base.nativeStatus.lifecycle_state = "stopped";
          base.nativeStatus.isulad_running = false;
          base.nativeStatus.broker_running = false;
          base.nativeStatus.p06_runtime_dir_state = "missing_dirs_or_link";
          base.nativeStatus.isula_var_link_state = "missing";
          return JSON.stringify(base);
        }
        base.nativeStatusMtimeMs = Date.now();
        base.nativeStatus.ok = true;
        base.nativeStatus.err = "";
        base.nativeStatus.running = false;
        base.nativeStatus.container_alive = false;
        base.nativeStatus.boot_completed = false;
        base.nativeStatus.container_status = "STOPPED";
        base.nativeStatus.s3_sync_prepared = true;
        if (phase === 1) {
          phase1Polls += 1;
          base.nativeStatus.action = "sync_config_cache";
          base.nativeStatus.config_cache_synced = false;
          base.nativeStatus.isulad_running = false;
          base.nativeStatus.p06_runtime_dir_state = "missing_dirs_or_link";
          base.nativeStatus.isula_var_link_state = "missing";
        } else if (phase === 2) {
          phase2Polls += 1;
          base.nativeStatus.action = "sync_config_cache";
          base.nativeStatus.config_cache_synced = true;
          base.nativeStatus.isulad_running = false;
          base.nativeStatus.p06_runtime_dir_state = "healed";
          base.nativeStatus.isula_var_link_state = "relinked";
        } else {
          base.nativeStatus.action = "prepare_env";
          base.nativeStatus.config_cache_synced = true;
          base.nativeStatus.isulad_running = true;
          base.nativeStatus.p06_runtime_dir_state = "healed";
          base.nativeStatus.isula_var_link_state = "relinked";
        }
        return JSON.stringify(base);
      };

      const resRec = await br.setContainerEnableAsync(true);
      assert.equal(resRec.ok, true, `P0-5a/P0-2 staged recovery should succeed, got: ${JSON.stringify(resRec)}`);
      assert.equal(enableWritten, true, "P0-5a must trigger enable=1 into opt1 ctl start");
      assert.ok(phase1Polls >= 1, `P0-2 test must observe Phase 1 (rp=6/cache_ready=0), got ${phase1Polls}`);
      assert.ok(phase2Polls >= 1, `P0-2 test must observe Phase 2 (isulad=false), got ${phase2Polls}`);
      assert.equal(prepareObservedPhase, 3,
        `P0-2 RACE: prepareEnvAsync fired early at phase=${prepareObservedPhase} instead of phase=3!`);
      assert.equal(prepareObservedCacheReady, "1", "P0-2: cache_ready must be 1 before prepareEnvAsync");
      assert.notEqual(prepareObservedRp, "6", "P0-2: must never invoke prepareEnvAsync during rp=6 quiesce");
      assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 1);
      mockEnv.fusionOverrides = null;

      /* 2. P0-5a Fail-Closed: if ctl_start emits fresh precondition_restart_device_not_false,
       *    must abort with 1013 and roll back enable=0 with 0 prepareEnvAsync calls! */
      rdVal = "true";
      imgDmgVal = "true";
      cacheReadyVal = "0";
      rpVal = "0";
      ctlPrestartVal = "false";
      nativeActiveVal = "0";
      enableWritten = false;
      mockEnv.paramVal = "0";
      mockEnv.fusionCalls.length = 0;
      globalThis.__mockSysParam.setSync = (k, v) => {
        origSetSync(k, v);
        if (k === "persist.dijun.anco_native.enable" && v === "1") {
          enableWritten = true;
        }
      };
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        if (!enableWritten) {
          base.nativeStatusMtimeMs = baseMtime;
          base.nativeStatus.ok = true;
          base.nativeStatus.err = "";
          base.nativeStatus.action = "stop";
          base.nativeStatus.running = false;
          base.nativeStatus.container_alive = false;
          base.nativeStatus.isulad_running = false;
          base.nativeStatus.p06_runtime_dir_state = "missing_dirs_or_link";
          return JSON.stringify(base);
        }
        base.nativeStatusMtimeMs = Date.now() + 10;
        base.nativeStatus.ok = false;
        base.nativeStatus.err = "precondition_restart_device_not_false";
        base.nativeStatus.action = "start";
        base.nativeStatus.running = false;
        base.nativeStatus.isulad_running = false;
        return JSON.stringify(base);
      };
      const resAbort = await br.setContainerEnableAsync(true);
      assert.equal(resAbort.ok, false, "P0-5a genuine ctl restart_device rejection must fail-closed");
      assert.equal(resAbort.code, 1013, `Expected 1013 on precondition_restart_device_not_false, got ${resAbort.code}`);
      assert.equal(mockEnv.paramVal, "0", "P0-5a aborted start must roll back enable=0");
      assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "prepareEnvAsync").length, 0,
        "Must NOT call prepareEnvAsync while restart_device remains true");

      /* 3. P0-5b Positive: 0-instance idle standby (enable=0, running=false, isulad_running=false,
       *    all 6 init/lifecycle params strictly idle) with restart_device=true MUST confirm stopped
       *    with ZERO SA 66854 getRunningStatus wake-up and allow gms_microg switch without false -16! */
      rdVal = "true";
      imgDmgVal = "true";
      cacheReadyVal = "0";
      rpVal = "0";
      ctlStateVal = "false";
      ctlPrestartVal = "false";
      nativeActiveVal = "0";
      stopFailedVal = "0";
      rgmStateVal = "stopped";
      enableWritten = false;
      mockEnv.paramVal = "0";
      mockEnv.gmsModeParamVal = "off";
      mockEnv.fusionCalls.length = 0;
      mockEnv.nativeCalls.length = 0;
      mockEnv.fusionOverrides = {
        getRunningStatus: async () => {
          throw new Error("SA 66854 must not be woken on restart_device=true 0-instance standby");
        }
      };
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        base.nativeStatusMtimeMs = Date.now();
        base.nativeStatus.ok = true;
        base.nativeStatus.err = "";
        base.nativeStatus.action = "stop";
        base.nativeStatus.running = false;
        base.nativeStatus.container_alive = false;
        base.nativeStatus.boot_completed = false;
        base.nativeStatus.container_pid = 0;
        base.nativeStatus.container_status = "stopped";
        base.nativeStatus.param_state = "stopped";
        base.nativeStatus.lifecycle_state = "stopped";
        base.nativeStatus.fusion_ctl_ret = 0;
        base.nativeStatus.isulad_running = false;
        base.nativeStatus.broker_running = false;
        base.nativeStatus.ondemand_sa_quiescing = false;
        base.nativeStatus.bms_oh_caller_list_present = true;
        base.nativeStatus.hmos_fusion_droi_tong_whitelisted = true;
        if (base.freezerStatus) {
          base.freezerStatus.container_enabled = false;
        }
        return JSON.stringify(base);
      };
      const stCheck = await br.confirmContainerStoppedAsync(1, 0);
      assert.equal(stCheck.stopped, true, `P0-5b standby should confirm stopped without -16, got: ${JSON.stringify(stCheck)}`);
      assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "getRunningStatus").length, 0,
        "P0-5b restart_device=true standby MUST NOT wake SA 66854 getRunningStatus");
      const swRes = await br.runControlActionAsync("gms_microg");
      assert.equal(swRes.ok, true, `P0-5b gms_microg switch on standby should succeed, got: ${JSON.stringify(swRes)}`);
      assert.equal(mockEnv.gmsModeParamVal, "microg");

      /* 3b. P0-5b mid-probe ENOENT error: restart_device starts false, SA 66854 probe hits isulad ENOENT
       *     and flips restart_device=true while throwing/returning error (NOT containerStarted=0) ->
       *     recognizes 0-instance standby without false -16! */
      rdVal = "false";
      mockEnv.gmsModeParamVal = "off";
      mockEnv.fusionOverrides = {
        getRunningStatus: async () => {
          rdVal = "true";
          throw new Error("rgm_isulad_enoent_ret7");
        }
      };
      const stMid = await br.confirmContainerStoppedAsync(1, 0);
      assert.equal(stMid.stopped, true, `P0-5b mid-probe ENOENT standby should not emit false -16, got: ${JSON.stringify(stMid)}`);

      /* 3c. P0-3 Negative Matrix (5 strict stop-gate interceptions under restart_device=true):
       *     stop_failed=1, ctl.prestart=true, native.active=1, restart_phase=6/7, and f.containerStarted=true
       *     MUST ALL be blocked (stopped=false, gms_microg rejected with 0 overlay switch)! */
      const p03NegCases = [
        { name: "stop_failed=1", setup: () => { stopFailedVal = "1"; }, reset: () => { stopFailedVal = "0"; } },
        { name: "ctl.prestart=true", setup: () => { ctlPrestartVal = "true"; }, reset: () => { ctlPrestartVal = "false"; } },
        { name: "native.active=1", setup: () => { nativeActiveVal = "1"; }, reset: () => { nativeActiveVal = "0"; } },
        { name: "restart_phase=6", setup: () => { rpVal = "6"; }, reset: () => { rpVal = "0"; } },
        { name: "restart_phase=7", setup: () => { rpVal = "7"; }, reset: () => { rpVal = "0"; } },
      ];
      for (const tc of p03NegCases) {
        rdVal = "true";
        mockEnv.paramVal = "0";
        mockEnv.gmsModeParamVal = "off";
        mockEnv.fusionOverrides = { getRunningStatus: async () => { throw new Error("sa_err_during_transition"); } };
        tc.setup();
        try {
          const negStop = await br.confirmContainerStoppedAsync(1, 0);
          assert.equal(negStop.stopped, false, `P0-3 NEG FAIL (${tc.name}): MUST block standby bypass`);
          const negSw = await br.runControlActionAsync("gms_microg");
          assert.equal(negSw.ok, false, `P0-3 NEG FAIL (${tc.name}): MUST block gms_microg switch`);
          assert.equal(mockEnv.gmsModeParamVal, "off", `P0-3 NEG FAIL (${tc.name}): gms param must stay off`);
        } finally {
          tc.reset();
        }
      }

      /* 3d. P0-3 f.containerStarted=true MUST NEVER be bypassed even when restart_device=true! */
      rdVal = "true";
      mockEnv.paramVal = "0";
      mockEnv.gmsModeParamVal = "off";
      mockEnv.fusionRunningStatus = 0; /* FUSION_CONTAINER_STARTED */
      mockEnv.fusionOverrides = { getRunningStatus: async () => 0 };
      /* Force probe path via ctl.state=false, rd=false -> flips rd=true while returning 0 (STARTED) */
      rdVal = "false";
      mockEnv.fusionOverrides = {
        getRunningStatus: async () => {
          rdVal = "true";
          return 0; /* FUSION_CONTAINER_STARTED */
        }
      };
      const negStarted = await br.confirmContainerStoppedAsync(1, 0);
      assert.equal(negStarted.stopped, false, "P0-3 NEG FAIL (f.containerStarted=true): MUST NOT bypass as stopped");
      assert.equal(negStarted.code, -16, `P0-3 f.containerStarted=true must report -16, got ${negStarted.code}`);
      rdVal = "false";
      const negStartedSw = await br.runControlActionAsync("gms_microg");
      assert.equal(negStartedSw.ok, false, "P0-3 f.containerStarted=true must block gms_microg");

      /* Real running=true MUST still be rejected with -16 */
      rdVal = "false";
      mockEnv.fusionOverrides = null;
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        base.nativeStatus.ok = true;
        base.nativeStatus.err = "";
        base.nativeStatus.running = true;
        base.nativeStatus.container_alive = true;
        base.nativeStatus.isulad_running = true;
        base.nativeStatus.container_pid = 5120;
        base.nativeStatus.container_status = "running";
        return JSON.stringify(base);
      };
      mockEnv.fusionRunningStatus = 0;
      const runCheck = await br.confirmContainerStoppedAsync(1, 0);
      assert.equal(runCheck.stopped, false);
      assert.equal(runCheck.code, -16, `Genuine running=true must still return -16, got ${runCheck.code}`);
    } finally {
      globalThis.__mockSysParam.getSync = origGetSync;
      globalThis.__mockSysParam.setSync = origSetSync;
      globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
      mockEnv.fusionOverrides = null;
      mockEnv.fusionEnabled = false;
      mockEnv.restartDeviceParam = "false";
    }

    /* 4. P0-5b UI cross-card isolation: switching microG/GMS (even while pending or failing)
     *    MUST NOT turn APK install button into "正在校验与安装..." or color __apkResultMsg red! */
    mockEnv.paramVal = "0";
    mockEnv.gmsModeParamVal = "off";
    mockEnv.containerRunning = false;
    mockEnv.customStatusJson = null;
    mockEnv.denyControl = false;
    const origCtlAsync = globalThis.__mockAnCoNative.ancoControlAsync;
    let releaseGms = null;
    globalThis.__mockAnCoNative.ancoControlAsync = (action, ...rest) => {
      if (action === "gms_microg") {
        return new Promise((resolve) => {
          releaseGms = () => resolve(JSON.stringify({ ok: false, code: -16, error: "busy_test" }));
        });
      }
      return origCtlAsync(action, ...rest);
    };
    const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
    renderInitial(page);
    await new Promise((r) => setTimeout(r, 20));
    page.updateDirtyElements();
    try {
      findBtns(page._root, /^microG$/)[0].props.onClick();
      await new Promise((r) => setTimeout(r, 20));
      page.updateDirtyElements();
      assert.equal(Boolean(page.__busy.get()), true, "GMS switch should be busy while pending");
      assert.equal(Boolean(page.__apkBusy.get()), false, "P0-5b: GMS switch MUST NOT set __apkBusy");
      assert.equal(Boolean(page.__apkError.get()), false, "P0-5b: GMS switch MUST NOT set __apkError");
      const midTexts = allTexts(page._root);
      assert.equal(midTexts.includes("正在校验与安装..."), false,
        "P0-5b: GMS switch MUST NOT mutate APK button text to '正在校验与安装...'");
      assert.equal(midTexts.includes("校验并安装 APK"), true,
        "P0-5b: APK button must remain '校验并安装 APK' during GMS switch");

      assert.equal(typeof releaseGms, "function", "Expected pending gms_microg promise");
      releaseGms();
      await new Promise((r) => setTimeout(r, 20));
      page.updateDirtyElements();
      assert.equal(Boolean(page.__isError.get()), true, "Failed GMS switch sets global toast error");
      assert.equal(Boolean(page.__apkError.get()), false, "P0-5b: Failed GMS switch MUST NOT contaminate __apkError");

      /* Conversely, invalid APK path validation sets __apkError=true directly on the APK card */
      page.__apkInputPath.set("../evil.apk");
      findBtns(page._root, /^校验并安装 APK$/)[0].props.onClick();
      await new Promise((r) => setTimeout(r, 15));
      page.updateDirtyElements();
      assert.equal(Boolean(page.__apkError.get()), true, "Invalid APK path must set __apkError=true");
    } finally {
      globalThis.__mockAnCoNative.ancoControlAsync = origCtlAsync;
      page.aboutToBeDeleted();
    }
  });

  await test("TS17_B000046_W0_UNCONDITIONAL_WAIT_ENV30_PRIVACY_AND_UI_POLISH", async () => {
    const br = new ancoBridgeMod.AnCoBridge();
    const safeBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SafeAreaBus.ts")).href);
    const secBus = await import(pathToFileURL(path.join(ETS_DIR, "model/SectionBus.ts")).href);
    const origGetSync = globalThis.__mockSysParam.getSync;
    const origSetSync = globalThis.__mockSysParam.setSync;
    const origGetStatus = globalThis.__mockAnCoNative.ancoGetStatusAsync;

    /* Helper sanity checks for new transitional env_state=30 exports */
    assert.equal(ancoBridgeMod.FUSION_ENV_STATE_EXTRACTING, 30);
    assert.equal(ancoBridgeMod.isTransitionalFusionEnvState(0), true);
    assert.equal(ancoBridgeMod.isTransitionalFusionEnvState(30), true);
    assert.equal(ancoBridgeMod.isTransitionalFusionEnvState(1), false);
    assert.equal(ancoBridgeMod.isTransitionalFusionEnvState(2), false);
    assert.equal(ancoBridgeMod.isTransitionalFusionEnvState(999), false);

    /* 1. Regular cold start (prevEnableVal="0", restart_device="false", image_damaged="",
     *    enteredViaStaleRestartRecovery===false) + delayed opt1-ctl start + initial env_state=30:
     *    MUST unconditionally wait for ctl.sh start receipt (p06 + config_cache_synced + isulad_running),
     *    pass privacyProtocol + userProtocol to prepareEnvAsync, and poll env_state 30 -> 1 (and 30 -> 2)
     *    with ZERO 15ms rollback! Also verify concurrent ctl.sh action="start" (container_alive=true). */
    for (const scenario of [
      { name: "env30_to_1_prepare_env", finalEnv: 1, finalAction: "prepare_env", finalAlive: false, finalStatus: "STOPPED" },
      { name: "env30_to_2_prepare_env", finalEnv: 2, finalAction: "prepare_env", finalAlive: false, finalStatus: "STOPPED" },
      { name: "env30_to_1_concurrent_start", finalEnv: 1, finalAction: "start", finalAlive: true, finalStatus: "running" },
    ]) {
      let ctlPhase = 0;
      let cacheReady = "0";
      let nativeActive = "0";
      let enableWritten = false;
      let prepObservedCtlPhase = -1;
      let prepObservedOpt = null;
      let envPolls = 0;
      const baseMtime = Date.now() - 4000;

      mockEnv.paramVal = "0";
      mockEnv.restartDeviceParam = "false";
      mockEnv.privacyVerParam = "1402";
      mockEnv.presetVerParam = "PHGSI-LGRP1-CHN 104.5.5.130DH(SP10)";
      mockEnv.fusionEnabled = true;
      mockEnv.fusionPrivacyRecord = { protocolVersion: "1402", operation: 0 };
      mockEnv.privacyEnableParam = "true";
      mockEnv.privacyStatusParam = "1";
      mockEnv.fusionRunningStatus = 1;
      mockEnv.fusionEnvState = 30;
      mockEnv.fusionPrepareRc = 0;
      mockEnv.fusionStartRc = 0;
      mockEnv.fusionCalls.length = 0;
      mockEnv.customStatusJson = null;

      globalThis.__mockSysParam.getSync = (k, defVal) => {
        if (k === "hmos_fusion_mgr.ctl.restart_device") return "false";
        if (k === "persist.hmos_fusion_mgr.image_damaged") return "";
        if (k === "dijun.anco_native.cache_ready") return cacheReady;
        if (k === "dijun.anco_native.restart_phase") return ctlPhase === 1 ? "6" : "0";
        if (k === "dijun.anco_native.active") return nativeActive;
        if (k === "hmos_fusion_mgr.ctl.prestart") return enableWritten ? "true" : "false";
        return origGetSync(k, defVal);
      };
      globalThis.__mockSysParam.setSync = (k, v) => {
        if (k === "persist.dijun.anco_native.enable") {
          mockEnv.paramVal = String(v);
          if (String(v) === "1") {
            enableWritten = true;
            nativeActive = "1";
            ctlPhase = 1; /* ctl.sh still healing p06 / syncing cache / waiting isulad */
            cacheReady = "0";
            setTimeout(() => {
              ctlPhase = 2; /* ctl.sh emitted prepare_env receipt */
              cacheReady = "1";
            }, 170);
          }
          return;
        }
        origSetSync(k, v);
      };
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        if (!enableWritten) {
          base.nativeStatusMtimeMs = baseMtime;
          base.nativeStatus.ok = true;
          base.nativeStatus.err = "";
          base.nativeStatus.action = "stop";
          base.nativeStatus.running = false;
          base.nativeStatus.container_alive = false;
          base.nativeStatus.boot_completed = false;
          base.nativeStatus.container_status = "stopped";
          base.nativeStatus.isulad_running = false;
          base.nativeStatus.config_cache_synced = false;
          base.nativeStatus.p06_runtime_dir_state = "missing_dirs_or_link";
          base.nativeStatus.isula_var_link_state = "missing";
          return JSON.stringify(base);
        }
        base.nativeStatusMtimeMs = Date.now();
        base.nativeStatus.ok = true;
        base.nativeStatus.err = "";
        base.nativeStatus.fusion_ctl_ret = 0;
        base.nativeStatus.running = false;
        base.nativeStatus.boot_completed = false;
        base.nativeStatus.s3_sync_prepared = true;
        if (ctlPhase < 2) {
          base.nativeStatus.action = "sync_config_cache";
          base.nativeStatus.container_alive = false;
          base.nativeStatus.container_status = "STOPPED";
          base.nativeStatus.config_cache_synced = false;
          base.nativeStatus.isulad_running = false;
          base.nativeStatus.p06_runtime_dir_state = "missing_dirs_or_link";
          base.nativeStatus.isula_var_link_state = "missing";
        } else {
          base.nativeStatus.action = envPolls >= 3 ? scenario.finalAction : "prepare_env";
          base.nativeStatus.container_alive = envPolls >= 3 ? scenario.finalAlive : false;
          base.nativeStatus.container_status = envPolls >= 3 ? scenario.finalStatus : "STOPPED";
          base.nativeStatus.config_cache_synced = true;
          base.nativeStatus.isulad_running = true;
          base.nativeStatus.p06_runtime_dir_state = "healed";
          base.nativeStatus.isula_var_link_state = "relinked";
        }
        return JSON.stringify(base);
      };
      mockEnv.fusionOverrides = {
        prepareEnvAsync: async (_osType, cb, opt) => {
          prepObservedCtlPhase = ctlPhase;
          prepObservedOpt = { ...opt };
          if (typeof cb?.notifyFusionEnvStateChange === "function") cb.notifyFusionEnvStateChange(30);
          return 0;
        },
        getEnvState: async () => {
          envPolls += 1;
          return envPolls <= 3 ? 30 : scenario.finalEnv;
        },
        startContainer: async () => {
          mockEnv.fusionCalls.push({ fn: "startContainer", osType: 0 });
          mockEnv.fusionRunningStatus = 0;
          return 0;
        }
      };

      try {
        const res = await br.setContainerEnableAsync(true);
        assert.equal(res.ok, true, `TS17 (${scenario.name}) must succeed without 15ms rollback: ${JSON.stringify(res)}`);
        assert.equal(mockEnv.paramVal, "1", `TS17 (${scenario.name}) enable must remain 1`);
        assert.equal(prepObservedCtlPhase, 2,
          `TS17 (${scenario.name}) MUST wait for ctl.sh start receipt even when restart_device=false (got phase=${prepObservedCtlPhase})`);
        assert.ok(prepObservedOpt && prepObservedOpt.privacyProtocol === "1402" && prepObservedOpt.userProtocol === "1402",
          `TS17 (${scenario.name}) prepareEnvAsync must pass privacyProtocol+userProtocol, got ${JSON.stringify(prepObservedOpt)}`);
        assert.ok(envPolls >= 4, `TS17 (${scenario.name}) must poll across env_state=30 -> ${scenario.finalEnv}, got polls=${envPolls}`);
        assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 1,
          `TS17 (${scenario.name}) must invoke startContainer once after ready state`);
      } finally {
        globalThis.__mockSysParam.getSync = origGetSync;
        globalThis.__mockSysParam.setSync = origSetSync;
        globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
        mockEnv.fusionOverrides = null;
      }
    }

    /* 2. Negative: Persistent env_state=30 timeout -> honestly fails (-110), rolls back enable=0, 0 startContainer! */
    {
      const realSetTimeout = globalThis.setTimeout;
      const realDateNow = Date.now;
      let fakeNow = realDateNow();
      let env30Polls = 0;
      const baseMtime = fakeNow - 5000;
      let enableWritten = false;
      mockEnv.paramVal = "0";
      mockEnv.restartDeviceParam = "false";
      mockEnv.fusionEnabled = true;
      mockEnv.fusionPrivacyRecord = { protocolVersion: "1402", operation: 0 };
      mockEnv.privacyEnableParam = "true";
      mockEnv.privacyStatusParam = "1";
      mockEnv.fusionCalls.length = 0;
      mockEnv.customStatusJson = null;

      Date.now = () => fakeNow;
      globalThis.setTimeout = (fn, ms) => {
        const delay = Number(ms) || 0;
        if (delay >= 10000) {
          /* Let verifyPrepareBarrierReadyAsync hit its own bounded env_state=30 deadline before outer race */
          return realSetTimeout(fn, 2000);
        }
        return realSetTimeout(() => {
          fakeNow += Math.max(delay, 500);
          fn();
        }, 1);
      };
      globalThis.__mockSysParam.getSync = (k, defVal) => {
        if (k === "hmos_fusion_mgr.ctl.restart_device") return "false";
        if (k === "persist.hmos_fusion_mgr.image_damaged") return "";
        if (k === "dijun.anco_native.cache_ready") return enableWritten ? "1" : "0";
        if (k === "dijun.anco_native.restart_phase") return "0";
        if (k === "dijun.anco_native.active") return enableWritten ? "1" : "0";
        if (k === "hmos_fusion_mgr.ctl.prestart") return enableWritten ? "true" : "false";
        return origGetSync(k, defVal);
      };
      globalThis.__mockSysParam.setSync = (k, v) => {
        if (k === "persist.dijun.anco_native.enable") {
          mockEnv.paramVal = String(v);
          if (String(v) === "1") enableWritten = true;
          return;
        }
        origSetSync(k, v);
      };
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        base.nativeStatusMtimeMs = enableWritten ? fakeNow : baseMtime;
        base.nativeStatus.ok = true;
        base.nativeStatus.err = "";
        base.nativeStatus.action = enableWritten ? "prepare_env" : "stop";
        base.nativeStatus.running = false;
        base.nativeStatus.container_alive = false;
        base.nativeStatus.boot_completed = false;
        base.nativeStatus.container_status = "STOPPED";
        base.nativeStatus.fusion_ctl_ret = 0;
        base.nativeStatus.config_cache_synced = enableWritten;
        base.nativeStatus.isulad_running = enableWritten;
        base.nativeStatus.p06_runtime_dir_state = "healed";
        base.nativeStatus.isula_var_link_state = "relinked";
        base.nativeStatus.s3_sync_prepared = true;
        return JSON.stringify(base);
      };
      mockEnv.fusionOverrides = {
        prepareEnvAsync: async () => 0,
        getEnvState: async () => {
          env30Polls += 1;
          return 30;
        },
        startContainer: async () => {
          mockEnv.fusionCalls.push({ fn: "startContainer", osType: 0 });
          return 0;
        }
      };
      try {
        const resTimeout = await br.setContainerEnableAsync(true);
        assert.equal(resTimeout.ok, false, "Persistent env_state=30 must fail on bounded timeout");
        assert.equal(resTimeout.code, -110, `Expected -110 on env_state=30 timeout, got ${resTimeout.code}`);
        assert.equal(resTimeout.rollbackAttempted, true);
        assert.equal(resTimeout.rollbackOk, true);
        assert.equal(mockEnv.paramVal, "0", "Persistent env_state=30 timeout must roll back enable=0");
        assert.ok(env30Polls >= 5, `Expected multiple bounded backoff polls on env_state=30, got ${env30Polls}`);
        assert.ok(resTimeout.message.includes("超时"), `Expected clear timeout message, got: ${resTimeout.message}`);
        assert.equal(mockEnv.fusionCalls.filter((c) => c.fn === "startContainer").length, 0,
          "Persistent env_state=30 timeout must NEVER invoke startContainer");
      } finally {
        Date.now = realDateNow;
        globalThis.setTimeout = realSetTimeout;
        globalThis.__mockSysParam.getSync = origGetSync;
        globalThis.__mockSysParam.setSync = origSetSync;
        globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
        mockEnv.fusionOverrides = null;
      }
    }

    /* 3. Negative + Positive: syncPrivacyAndPrepareAsync NEVER claims "已准备就绪" while env_state=30 or isulad stopped! */
    for (const tc of [
      { name: "env30_isulad_off", envState: 30, isulad: false, expectReady: false },
      { name: "env2_isulad_off", envState: 2, isulad: false, expectReady: false },
      { name: "env1_isulad_on", envState: 1, isulad: true, expectReady: true },
    ]) {
      mockEnv.paramVal = "0";
      mockEnv.privacyVerParam = "1402";
      mockEnv.fusionEnabled = true;
      mockEnv.fusionPersistPrivacy = true;
      mockEnv.fusionPrivacyRecord = null;
      mockEnv.fusionRunningStatus = 1;
      mockEnv.fusionEnvState = tc.envState;
      mockEnv.customStatusJson = null;
      globalThis.__mockAnCoNative.ancoGetStatusAsync = async () => {
        const base = JSON.parse(mockEnv.statusJson);
        base.nativeStatusMtimeMs = Date.now();
        base.nativeStatus.ok = true;
        base.nativeStatus.err = "";
        base.nativeStatus.action = "stop";
        base.nativeStatus.running = false;
        base.nativeStatus.container_alive = false;
        base.nativeStatus.boot_completed = false;
        base.nativeStatus.isulad_running = tc.isulad;
        return JSON.stringify(base);
      };
      mockEnv.fusionOverrides = {
        prepareEnvAsync: async () => 0,
        getEnvState: async () => tc.envState,
        getRunningStatus: async () => 1,
      };
      const page = new ancoPageMod.AnCoPlanBPage(undefined, {});
      renderInitial(page);
      await new Promise((r) => setTimeout(r, 20));
      page.updateDirtyElements();
      try {
        const syncBtn = findBtns(page._root, "同步隐私协议并准备融合环境")[0];
        assert.ok(syncBtn, `TS17 (${tc.name}) sync button missing`);
        syncBtn.props.onClick();
        await new Promise((r) => setTimeout(r, 30));
        page.updateDirtyElements();
        const notice = String(page.__noticeMsg.get() || "");
        if (tc.expectReady) {
          assert.equal(notice, "隐私协议 1402 已保存，安卓运行环境已准备就绪",
            `TS17 (${tc.name}) expected ready notice, got: ${notice}`);
        } else {
          assert.equal(notice, "隐私协议 1402 已保存，请打开上方总开关启动容器环境",
            `TS17 (${tc.name}) MUST NOT claim ready; got: ${notice}`);
          assert.equal(notice.includes("已准备就绪"), false,
            `TS17 (${tc.name}) fake-ready Toast leaked: ${notice}`);
        }
      } finally {
        page.aboutToBeDeleted();
        globalThis.__mockAnCoNative.ancoGetStatusAsync = origGetStatus;
        mockEnv.fusionOverrides = null;
      }
    }
    mockEnv.fusionEnabled = false;

    /* 4. P2 UI Polish: (a) Light/Dark Switch explicit switchStyle unselectedColor;
     *    (b) Battery daily bypass toggle OFF resets daily chargeLimit slider to 100% (not stuck at 80%)! */
    {
      safeBus.setDarkMode(false);
      const lightPage = new ancoPageMod.AnCoPlanBPage(undefined, {});
      renderInitial(lightPage);
      const lightToggles = [];
      walk(lightPage._root, (n) => { if (n.tag === "Toggle") lightToggles.push(n); });
      assert.ok(lightToggles.length >= 1, "AnCoPlanBPage must render native Switch toggles");
      assert.ok(
        lightToggles.every((t) => t.props.switchStyle && t.props.switchStyle.unselectedColor === "#73000000" && t.props.switchStyle.pointColor === "#FFFFFF"),
        `Light-mode Toggle.switchStyle must enforce #73000000 unselectedColor: ${JSON.stringify(lightToggles.map((t) => t.props.switchStyle))}`
      );
      safeBus.setDarkMode(true);
      lightPage.updateDirtyElements();
      assert.ok(
        lightToggles.every((t) => t.props.switchStyle && t.props.switchStyle.unselectedColor === "#66FFFFFF"),
        `Dark-mode Toggle.switchStyle must enforce #66FFFFFF unselectedColor`
      );
      safeBus.setDarkMode(false);
      lightPage.aboutToBeDeleted();

      mockEnv.batteryCalls.length = 0;
      mockEnv.batteryState.chargeLimit = 80;
      mockEnv.batteryState.normalBypassEnable = true;
      mockEnv.batteryState.bypass80 = true;
      secBus.initSectionEntry("battery");
      const batIdx = new indexMod.Index(undefined, {});
      renderInitial(batIdx);
      const batRows = [];
      walk(batIdx._root, (n) => { if (n.tag === "Row") batRows.push(n); });
      const dailyBypassRow = batRows.find((r) => {
        const txts = [];
        const tgs = [];
        walk(r, (c) => {
          if (c.tag === "Text") txts.push(String(c.initArgs[0] ?? ""));
          if (c.tag === "Toggle") tgs.push(c);
        });
        return txts.includes("日常电量上限旁路供电") && tgs.length === 1;
      });
      assert.ok(dailyBypassRow, "Battery section must render 日常电量上限旁路供电 toggle row");
      const dailyToggle = [];
      walk(dailyBypassRow, (c) => { if (c.tag === "Toggle") dailyToggle.push(c); });
      const sliders = [];
      walk(batIdx._root, (c) => { if (c.tag === "Slider") sliders.push(c); });
      assert.ok(sliders.length >= 1 && sliders[0].initArgs[0].value === 80, "Charge limit slider starts at 80%");
      dailyToggle[0].props.onChange(false);
      batIdx.updateDirtyElements();
      assert.equal(mockEnv.batteryCalls.length, 1, "Turning OFF daily bypass must call setBattery once");
      assert.equal(mockEnv.batteryCalls[0].limit, 100, "Turning OFF daily bypass must reset chargeLimit to 100");
      assert.equal(mockEnv.batteryCalls[0].normalBypass, 0, "Turning OFF daily bypass must persist normalBypass=0");
      assert.equal(Number(batIdx.__chargeLimit.get()), 100, "__chargeLimit observable must update to 100");
      assert.equal(sliders[0].initArgs[0].value, 100,
        `Charge limit slider visual value must return to 100 (not stuck at 80%), got ${sliders[0].initArgs[0].value}`);
      batIdx.aboutToBeDeleted();
      mockEnv.batteryState.chargeLimit = 100;
      mockEnv.batteryState.normalBypassEnable = false;
      mockEnv.batteryState.bypass80 = false;
    }
  });

  console.log(`WO_P2_03_TS_SUITE PASS=${pass} FAIL=${fail}`);
  process.exit(fail === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
