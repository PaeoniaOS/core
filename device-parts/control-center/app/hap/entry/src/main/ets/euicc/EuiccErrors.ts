/* SPDX-License-Identifier: Apache-2.0
 * EuiccErrors.ts - Exhaustive friendly Chinese error catalog for eUICC Manager UI.
 * Maps ALL errors from euicc_napi.c, euicc_napi_bridge.c, dijun_euicc_bridge.c,
 * euicc_lpa_core.c, euicc_es9plus.c, POSIX -errno, GSMA SGP.22 ES10c/BPP,
 * ES9+ HTTP status, ISO-7816 SW1-SW2 status words, ScanKit, and client validators.
 *
 * STRICT RULE: Never expose raw numeric error codes, rc=, HTTP digits, cmd=/reason=,
 * errno identifiers, or socket paths in user-facing titles/messages/suggestions.
 */

export type EuiccErrorCategory =
  | "bridge"
  | "card"
  | "activation_code"
  | "confirmation_code"
  | "network"
  | "storage"
  | "profile"
  | "scan"
  | "validation"
  | "system";

export interface EuiccFriendlyError {
  key: string;
  category: EuiccErrorCategory;
  title: string;
  message: string;
  suggestion: string;
}

export interface EuiccErrorContext {
  errText?: string;
  rc?: number;
  es10Rc?: number;
  op?: "probe" | "list" | "enable" | "disable" | "delete" | "set_nickname" | "download" | "dual_sim" | "scan" | "parse" | "copy" | "";
  step?: number;
  httpStatus?: number;
  bppCmdId?: number;
  bppReason?: number;
  swHex?: string;
  scanCode?: number;
}

const ERR_CATALOG: Record<string, EuiccFriendlyError> = {
  /* 1. NAPI & IPC bridge errors (euicc_napi.c / euicc_napi_bridge.c / dijun_euicc_bridge.c) */
  napi_unavailable: {
    key: "napi_unavailable",
    category: "bridge",
    title: "eSIM 底层组件未加载",
    message: "当前系统未提供实体 eSIM 管理组件，暂无法读写卡片。",
    suggestion: "请确认已安装包含 eSIM 管理组件的完整系统版本后重试。"
  },
  bridge_offline: {
    key: "bridge_offline",
    category: "bridge",
    title: "eSIM 服务暂未连接",
    message: "无法连接到后台 eSIM 卡片管理服务。",
    suggestion: "请稍候片刻再刷新；若持续无法连接，请重启设备后重新打开本页面。"
  },
  socket_failed: {
    key: "socket_failed",
    category: "bridge",
    title: "通信通道创建失败",
    message: "系统无法建立与 eSIM 服务的本地通信通道。",
    suggestion: "请关闭页面重新进入；如仍异常请重启设备。"
  },
  sock_path_too_long: {
    key: "sock_path_too_long",
    category: "bridge",
    title: "服务连接配置异常",
    message: "后台服务连接地址超出系统允许长度。",
    suggestion: "请恢复默认系统设置或升级系统后再试。"
  },
  send_failed: {
    key: "send_failed",
    category: "bridge",
    title: "指令发送中断",
    message: "向 eSIM 管理服务发送操作指令时连接中断。",
    suggestion: "请检查卡片是否松动并重新刷新列表后再试。"
  },
  timeout: {
    key: "timeout",
    category: "network",
    title: "操作响应超时",
    message: "等待实体卡或运营商服务器响应时间过长，本次操作已自动中止。",
    suggestion: "请确认网络稳定、卡片接触良好后重试；写卡中断可先刷新卡片状态确认是否已写入。"
  },
  empty_reply: {
    key: "empty_reply",
    category: "bridge",
    title: "未收到有效回复",
    message: "后台 eSIM 服务意外断开了连接，未返回操作结果。",
    suggestion: "请刷新卡槽状态确认当前卡片数据，再重新执行操作。"
  },
  invalid_request: {
    key: "invalid_request",
    category: "validation",
    title: "请求内容格式无效",
    message: "提交的卡片管理参数不符合安全校验要求，已被拦截。",
    suggestion: "请检查输入内容是否包含换行或异常字符后重试。"
  },
  bad_reply_json: {
    key: "bad_reply_json",
    category: "bridge",
    title: "返回信息无法识别",
    message: "后台服务返回了不完整或格式异常的卡片信息。",
    suggestion: "请重新点击刷新；若反复出现，请导出诊断日志供排查。"
  },
  missing_cmd: {
    key: "missing_cmd",
    category: "validation",
    title: "操作指令不完整",
    message: "未指定需要执行的 eSIM 操作类型。",
    suggestion: "请返回重试或重新打开本页面。"
  },
  unknown_cmd: {
    key: "unknown_cmd",
    category: "bridge",
    title: "不支持此操作",
    message: "当前后台 eSIM 服务版本暂不支持该操作指令。",
    suggestion: "请升级系统至最新完整版本后再试。"
  },
  missing_iccid: {
    key: "missing_iccid",
    category: "validation",
    title: "缺少号码标识",
    message: "未能获取到目标号码的卡号信息，无法执行操作。",
    suggestion: "请先刷新号码列表并重新选择目标号码。"
  },
  missing_params: {
    key: "missing_params",
    category: "validation",
    title: "填写信息不完整",
    message: "修改昵称或更新配置时缺少必要参数。",
    suggestion: "请重新打开弹窗并确认所有必填项均已填写。"
  },
  oom: {
    key: "oom",
    category: "system",
    title: "系统内存暂时不足",
    message: "当前设备可用内存偏低，未能完成此次 eSIM 操作。",
    suggestion: "请关闭部分后台应用释放内存后重试。"
  },

  /* 2. Card / slot / ATR errors */
  no_euicc: {
    key: "no_euicc",
    category: "card",
    title: "未检测到可写 eSIM 卡",
    message: "当前卡槽内未识别到支持管理的实体 eSIM 卡。",
    suggestion: "请确认已插入 9eSIM、ESTKme、5ber 或通用可写 eSIM 实体卡，并可尝试切换另一卡槽。"
  },
  open_isdr_failed: {
    key: "open_isdr_failed",
    category: "card",
    title: "无法打开卡片安全通道",
    message: "手机未能与实体 eSIM 卡建立安全管理连接。",
    suggestion: "请确认当前卡槽为可写 eSIM 卡而非普通 SIM 卡，或重新插拔卡托后重试。"
  },
  card_challenge_failed: {
    key: "card_challenge_failed",
    category: "card",
    title: "卡片随机校验失败",
    message: "读取实体卡安全随机值时发生异常。",
    suggestion: "请保持手机稳定勿取出卡托，稍后重新尝试下载。"
  },
  card_info_failed: {
    key: "card_info_failed",
    category: "card",
    title: "卡片规格读取失败",
    message: "未能读取实体卡版本与认证能力信息。",
    suggestion: "请先返回卡槽概览刷新状态，再重新扫码写卡。"
  },
  card_auth_failed: {
    key: "card_auth_failed",
    category: "card",
    title: "卡片双向鉴权未通过",
    message: "实体 eSIM 卡未能完成与运营商服务器的双向身份认证。",
    suggestion: "请确认该激活码未被使用或过期，并确认卡片支持该运营商证书体系。"
  },
  card_prepare_failed: {
    key: "card_prepare_failed",
    category: "card",
    title: "写卡准备阶段失败",
    message: "实体卡在准备接收号码数据时返回异常。",
    suggestion: "请检查确认码是否正确、卡片剩余空间是否充足后重试。"
  },
  atr_unsupported: {
    key: "atr_unsupported",
    category: "card",
    title: "卡片协议暂不兼容",
    message: "识别到当前卡片的通信协议响应不支持标准 eSIM 写入指令。",
    suggestion: "请确认卡片固件支持标准 GSMA 远程写卡协议或联系卡商核实兼容情况。"
  },

  /* 3. Activation code & client validation errors */
  empty: {
    key: "empty",
    category: "activation_code",
    title: "激活码为空",
    message: "请先扫码或粘贴运营商提供的激活码。",
    suggestion: "激活码通常位于运营商邮件或订单详情中的二维码下方。"
  },
  empty_ac: {
    key: "empty_ac",
    category: "activation_code",
    title: "激活码为空",
    message: "请先扫码或粘贴运营商提供的激活码。",
    suggestion: "激活码通常以 LPA:1$ 开头，请完整复制后粘贴。"
  },
  prefix_must_be_LPA: {
    key: "prefix_must_be_LPA",
    category: "activation_code",
    title: "激活码格式不正确",
    message: "输入的文本不是标准的 eSIM 激活码。",
    suggestion: "请确认激活码以 LPA:1$ 开头，并完整粘贴不要漏掉前缀。"
  },
  invalid_prefix: {
    key: "invalid_prefix",
    category: "activation_code",
    title: "激活码开头格式不正确",
    message: "仅支持标准 GSMA 格式的 eSIM 激活码。",
    suggestion: "请确认内容以 LPA:1$ 开头，勿混入网址或多余文字。"
  },
  length_invalid: {
    key: "length_invalid",
    category: "activation_code",
    title: "激活码长度超出范围",
    message: "激活码过短或过长，无法安全解析。",
    suggestion: "请重新扫描二维码或确认粘贴时未混入整段邮件正文。"
  },
  invalid_segments: {
    key: "invalid_segments",
    category: "activation_code",
    title: "激活码分段不合规",
    message: "激活码缺少必填字段或包含多余分隔符。",
    suggestion: "标准格式为 LPA:1$服务器地址$匹配码，可选附加组织标识与确认码标记。"
  },
  missing_smdp_or_matching_id: {
    key: "missing_smdp_or_matching_id",
    category: "activation_code",
    title: "激活码信息不完整",
    message: "缺少运营商下载服务器地址或匹配码。",
    suggestion: "请核对激活码中两个 $ 分隔的必填段是否完整。"
  },
  empty_smdp: {
    key: "empty_smdp",
    category: "activation_code",
    title: "服务器地址为空",
    message: "未能识别运营商下载服务器地址。",
    suggestion: "请重新粘贴完整激活码。"
  },
  invalid_smdp: {
    key: "invalid_smdp",
    category: "activation_code",
    title: "服务器地址非法",
    message: "激活码中的服务器地址包含不安全字符或格式无效。",
    suggestion: "请仅输入合法域名或 IPv4 地址，不要包含空格、路径或特殊符号。"
  },
  invalid_smdp_ipv6: {
    key: "invalid_smdp_ipv6",
    category: "activation_code",
    title: "暂不支持 IPv6 方括号地址",
    message: "当前 eSIM 下载引擎暂不支持解析带方括号的 IPv6 服务器地址。",
    suggestion: "请使用运营商提供的域名或 IPv4 地址重试。"
  },
  invalid_port: {
    key: "invalid_port",
    category: "activation_code",
    title: "服务器端口号无效",
    message: "激活码中指定的端口超出合法范围。",
    suggestion: "请核对运营商提供的原始激活码，通常无需手动填端口。"
  },
  invalid_matching_id: {
    key: "invalid_matching_id",
    category: "activation_code",
    title: "匹配码包含非法字符",
    message: "激活码中的匹配码包含不允许的符号或控制字符。",
    suggestion: "请重新扫描二维码，切勿在匹配码中添加空格或标点。"
  },
  invalid_oid: {
    key: "invalid_oid",
    category: "activation_code",
    title: "组织标识格式有误",
    message: "可选的运营商组织标识只允许数字和点号。",
    suggestion: "若运营商未提供组织标识，请留空该分段。"
  },
  invalid_confirm_flag: {
    key: "invalid_confirm_flag",
    category: "activation_code",
    title: "确认码标记无效",
    message: "激活码末尾的确认码标记仅允许为 0、1 或留空。",
    suggestion: "请检查激活码是否粘贴完整。"
  },
  forbidden_chars: {
    key: "forbidden_chars",
    category: "validation",
    title: "包含不安全字符",
    message: "输入内容检测到控制字符或非法注入符号，已自动拦截。",
    suggestion: "请清除异常字符后重新输入。"
  },
  parse_failed: {
    key: "parse_failed",
    category: "activation_code",
    title: "激活码解析失败",
    message: "未能正确解析当前激活码。",
    suggestion: "请重新扫描清晰二维码或手工核对每一段字符。"
  },

  /* 4. Confirmation code errors */
  confirm_code_required: {
    key: "confirm_code_required",
    category: "confirmation_code",
    title: "需要填写确认码",
    message: "该运营商配置启用了安全保护，必须输入确认码后才能下载。",
    suggestion: "请在运营商订单邮件或短信中查找确认码并填写后提交。"
  },
  confirm_code_invalid: {
    key: "confirm_code_invalid",
    category: "confirmation_code",
    title: "确认码格式不正确",
    message: "确认码长度过长或包含非法控制字符。",
    suggestion: "请仅填写运营商提供的字母或数字确认码。"
  },
  confirm_code_rejected: {
    key: "confirm_code_rejected",
    category: "confirmation_code",
    title: "确认码校验未通过",
    message: "实体卡拒绝了当前确认码，可能输入有误。",
    suggestion: "请仔细核对大小写并重新输入确认码；多次输错可能导致激活码被运营商锁定。"
  },

  /* 5. Network / ES9+ / download interruption errors */
  es9_init_failed: {
    key: "es9_init_failed",
    category: "network",
    title: "连接运营商服务器失败",
    message: "在建立写卡会话时无法通过运营商服务器校验。",
    suggestion: "请确认当前已连接稳定 Wi-Fi 或移动数据，并核对服务器地址未过期。"
  },
  es9_auth_failed: {
    key: "es9_auth_failed",
    category: "network",
    title: "服务器双向认证失败",
    message: "运营商服务器未能完成客户端身份确认。",
    suggestion: "请检查激活码是否已被他人绑定或已过有效期，确认无误后重试。"
  },
  es9_bpp_failed: {
    key: "es9_bpp_failed",
    category: "network",
    title: "下载号码包失败",
    message: "从运营商服务器获取号码配置包时出现异常。",
    suggestion: "请保持网络畅通后重试；若反复失败，请联系运营商补发激活码。"
  },
  es9_missing_tx: {
    key: "es9_missing_tx",
    category: "network",
    title: "服务器会话信息缺失",
    message: "运营商服务器未返回有效的写卡会话标识。",
    suggestion: "请稍后重试；若持续出现，说明服务器可能正在维护。"
  },
  es9_parse_failed: {
    key: "es9_parse_failed",
    category: "network",
    title: "服务器应答数据异常",
    message: "未能解析运营商服务器返回的认证或配置数据。",
    suggestion: "请检查网络是否被代理拦截，或切换网络后重新尝试。"
  },
  es9_bpp_missing: {
    key: "es9_bpp_missing",
    category: "network",
    title: "未获取到号码数据包",
    message: "运营商服务器已完成认证，但未下发可写入的号码包。",
    suggestion: "该激活码可能已被消耗或暂未就绪，请联系运营商核实订单状态。"
  },
  es9_bpp_decode_failed: {
    key: "es9_bpp_decode_failed",
    category: "network",
    title: "号码包解码失败",
    message: "下载的号码数据在传输中损坏或编码异常。",
    suggestion: "请切换稳定网络后重新执行下载写入。"
  },
  download_interrupted: {
    key: "download_interrupted",
    category: "network",
    title: "写卡过程中断",
    message: "下载或写入实体卡的过程中发生中断，未确认写入完成。",
    suggestion: "请先刷新当前卡槽号码列表查看是否已生成号码，避免重复消耗激活码。"
  },
  tls_unsupported: {
    key: "tls_unsupported",
    category: "network",
    title: "加密连接组件不可用",
    message: "系统当前缺少与运营商服务器安全通信所需组件。",
    suggestion: "请升级至完整系统版本后再尝试在线写卡。"
  },
  http_bad_request: {
    key: "http_bad_request",
    category: "network",
    title: "服务器拒绝了请求",
    message: "运营商服务器认为本次请求参数不符合规范。",
    suggestion: "请核对激活码是否完整，或重新获取新的激活码后重试。"
  },
  http_unauthorized: {
    key: "http_unauthorized",
    category: "network",
    title: "运营商鉴权未通过",
    message: "运营商服务器未授权此次下载。",
    suggestion: "请检查激活码及确认码是否正确，或联系运营商确认激活码状态。"
  },
  http_not_found: {
    key: "http_not_found",
    category: "network",
    title: "激活码或地址不存在",
    message: "运营商服务器上未找到对应的下载资源。",
    suggestion: "请核对激活码是否拼写错误，或确认激活码尚未失效。"
  },
  http_rate_limited: {
    key: "http_rate_limited",
    category: "network",
    title: "请求过于频繁",
    message: "运营商服务器已暂时限制访问频率。",
    suggestion: "请等待数分钟后再重新尝试。"
  },
  http_server_error: {
    key: "http_server_error",
    category: "network",
    title: "运营商服务器繁忙",
    message: "运营商下载平台暂时出现故障或维护。",
    suggestion: "请稍后再试，无需反复删除或修改现有号码。"
  },
  host_unreachable: {
    key: "host_unreachable",
    category: "network",
    title: "无法连接运营商地址",
    message: "当前网络无法解析或访问激活码中的运营商服务器。",
    suggestion: "请检查 Wi-Fi 或蜂窝网络连通性，以及设备日期时间是否准确。"
  },
  conn_refused: {
    key: "conn_refused",
    category: "network",
    title: "服务器拒绝连接",
    message: "运营商下载服务器未接受本次连接请求。",
    suggestion: "请确认激活码地址正确且当前网络可访问外网。"
  },

  /* 6. Storage / NVM errors */
  insufficient_nvram: {
    key: "insufficient_nvram",
    category: "storage",
    title: "实体卡存储空间不足",
    message: "当前实体 eSIM 卡剩余可用空间已不足以写入新的号码配置。",
    suggestion: "请先停用并删除不再使用的旧号码，释放空间后再重新下载。"
  },
  profile_slots_full: {
    key: "profile_slots_full",
    category: "storage",
    title: "实体卡号码容量已满",
    message: "该实体卡已达到可保存的号码数量上限或可用空间耗尽。",
    suggestion: "请先清理不再需要的已停用号码后再尝试添加新号码。"
  },

  /* 7. Profile lifecycle errors */
  nick_too_long: {
    key: "nick_too_long",
    category: "validation",
    title: "昵称长度超出限制",
    message: "卡片芯片要求昵称不超过 63 字节（约 21 个汉字或 63 个英文字母）。",
    suggestion: "请缩短昵称后重新保存。"
  },
  nick_invalid: {
    key: "nick_invalid",
    category: "validation",
    title: "昵称包含不支持字符",
    message: "昵称中不允许包含换行符或控制字符。",
    suggestion: "请仅使用常见中文、字母、数字或短横线。"
  },
  iccid_invalid: {
    key: "iccid_invalid",
    category: "validation",
    title: "号码标识格式无效",
    message: "目标号码的卡号仅允许数字字符。",
    suggestion: "请刷新号码列表后重新选择。"
  },
  delete_enabled_forbidden: {
    key: "delete_enabled_forbidden",
    category: "profile",
    title: "不能直接删除启用中的号码",
    message: "该号码当前正在使用中，直接删除可能导致断网且被卡片拒绝。",
    suggestion: "请先停用该号码或切换到其他号码，再执行删除操作。"
  },
  es10_not_found: {
    key: "es10_not_found",
    category: "profile",
    title: "卡内未找到目标号码",
    message: "该号码可能已被删除或卡槽发生了变化。",
    suggestion: "请刷新号码列表同步最新卡片内容。"
  },
  es10_wrong_state_enable: {
    key: "es10_wrong_state_enable",
    category: "profile",
    title: "号码已处于启用状态",
    message: "当前无需重复启用此号码。",
    suggestion: "如网络未恢复，请尝试刷新卡槽状态或重启飞行模式。"
  },
  es10_wrong_state_disable: {
    key: "es10_wrong_state_disable",
    category: "profile",
    title: "号码已处于停用状态",
    message: "当前无需重复停用此号码。",
    suggestion: "请刷新列表核对最新状态。"
  },
  es10_policy_disallowed: {
    key: "es10_policy_disallowed",
    category: "profile",
    title: "运营商策略不允许此操作",
    message: "该号码带有运营商限制策略，拒绝了当前修改或删除请求。",
    suggestion: "请联系对应运营商客服确认号码状态与管理权限。"
  },
  es10_wrong_reenable: {
    key: "es10_wrong_reenable",
    category: "profile",
    title: "当前状态暂不允许重新启用",
    message: "卡片策略限制了此号码的再次激活。",
    suggestion: "请稍后刷新或联系运营商协助处理。"
  },
  es10_cat_busy: {
    key: "es10_cat_busy",
    category: "card",
    title: "实体卡正忙",
    message: "卡片正在处理其他通信或通话任务，暂无法切换号码。",
    suggestion: "请结束当前通话或等待数秒后再试。"
  },
  es10_undefined: {
    key: "es10_undefined",
    category: "card",
    title: "实体卡未能完成操作",
    message: "卡片内部返回了未分类的拒绝结果。",
    suggestion: "请稍后重试；若反复失败，可切换飞行模式或重启设备后再试。"
  },

  /* 8. BPP install errors */
  bpp_invalid_input: {
    key: "bpp_invalid_input",
    category: "card",
    title: "号码配置参数无效",
    message: "下发的号码配置包内容未被实体卡接受。",
    suggestion: "请确认激活码完整且未被修改后重试。"
  },
  bpp_invalid_sig: {
    key: "bpp_invalid_sig",
    category: "card",
    title: "号码包签名校验失败",
    message: "实体卡无法验证该号码包的安全签名。",
    suggestion: "请确认此激活码来自正规运营商且卡片兼容该证书体系。"
  },
  bpp_invalid_tx: {
    key: "bpp_invalid_tx",
    category: "network",
    title: "写卡会话已失效",
    message: "此次下载会话已过期或与卡片记录不一致。",
    suggestion: "请重新发起下载写入流程。"
  },
  bpp_unsupported_class: {
    key: "bpp_unsupported_class",
    category: "card",
    title: "卡片不支持该号码类型",
    message: "当前实体 eSIM 卡不支持写入此类型配置。",
    suggestion: "请向运营商申请正式商用型 eSIM 激活码。"
  },
  bpp_scp_error: {
    key: "bpp_scp_error",
    category: "card",
    title: "安全写入通道校验异常",
    message: "与实体卡建立加密写入通道时出现安全校验错误。",
    suggestion: "请保持卡托接触稳定，重新发起写入。"
  },
  bpp_iccid_exists: {
    key: "bpp_iccid_exists",
    category: "profile",
    title: "号码已存在于卡内",
    message: "该实体卡中已经写入了相同的号码，无需重复下载。",
    suggestion: "请返回号码列表查找并直接启用该号码。"
  },
  bpp_iccid_mismatch: {
    key: "bpp_iccid_mismatch",
    category: "card",
    title: "号码校验信息不一致",
    message: "下载包内的号码标识与卡片校验结果不符。",
    suggestion: "请核对激活码并联系运营商确认订单。"
  },
  bpp_pe_error: {
    key: "bpp_pe_error",
    category: "card",
    title: "写入号码元素失败",
    message: "实体卡解析并保存运营商配置文件时失败。",
    suggestion: "请确认卡片空间充足且固件支持该运营商配置格式。"
  },
  bpp_invalid_cert: {
    key: "bpp_invalid_cert",
    category: "card",
    title: "运营商证书不受信任",
    message: "实体卡内预置的根证书不信任当前运营商服务器。",
    suggestion: "请确认卡片为支持正式商用证书的 eSIM 卡。"
  },
  bpp_unsupported_algo: {
    key: "bpp_unsupported_algo",
    category: "card",
    title: "加密算法暂不兼容",
    message: "当前实体卡硬件不支持该号码包采用的加密算法。",
    suggestion: "请联系运营商确认是否提供兼容的激活码。"
  },

  /* 9. ISO-7816 / SW1-SW2 status words */
  sw_wrong_length: {
    key: "sw_wrong_length",
    category: "card",
    title: "卡片指令长度异常",
    message: "发送给实体卡的数据分包长度超出卡片限制。",
    suggestion: "请刷新卡片后重试。"
  },
  sw_security_denied: {
    key: "sw_security_denied",
    category: "card",
    title: "卡片安全权限不足",
    message: "实体卡拒绝了此次安全访问请求。",
    suggestion: "请确认该卡片已开启标准管理通道且未被锁卡。"
  },
  sw_condition_not_sat: {
    key: "sw_condition_not_sat",
    category: "card",
    title: "当前卡片状态不支持",
    message: "实体卡当前不满足执行该操作的条件。",
    suggestion: "请先结束通话或等待卡片初始化完成后重试。"
  },
  sw_wrong_data: {
    key: "sw_wrong_data",
    category: "card",
    title: "卡片拒绝了指令参数",
    message: "实体卡检测到请求数据格式不符合预期。",
    suggestion: "请核对输入信息并重新刷新后再试。"
  },
  sw_app_not_found: {
    key: "sw_app_not_found",
    category: "card",
    title: "未找到卡片管理应用",
    message: "卡内未发现标准的 eSIM 管理应用标识。",
    suggestion: "当前卡槽可能插入的是普通 SIM 卡而非可写 eSIM 实体卡。"
  },
  sw_not_enough_memory: {
    key: "sw_not_enough_memory",
    category: "storage",
    title: "实体卡存储空间已满",
    message: "实体卡芯片没有足够的内部空间完成本次写入。",
    suggestion: "请先删除不需要的旧号码后再重试。"
  },

  /* 10. POSIX / system errors */
  perm_denied: {
    key: "perm_denied",
    category: "bridge",
    title: "访问权限受限",
    message: "当前页面未能获得执行此 eSIM 操作所需的系统权限。",
    suggestion: "请从系统设置的移动网络入口重新打开本页面。"
  },
  busy: {
    key: "busy",
    category: "card",
    title: "卡片通道正被占用",
    message: "其他任务正在访问实体 eSIM 卡通道。",
    suggestion: "请稍候数秒后再重新尝试操作。"
  },
  io_error: {
    key: "io_error",
    category: "card",
    title: "卡片读写通信异常",
    message: "与实体 eSIM 卡交换数据时发生通信错误。",
    suggestion: "请确认卡托插紧、网络稳定后刷新重试。"
  },
  proto_error: {
    key: "proto_error",
    category: "card",
    title: "卡片响应协议异常",
    message: "收到了无法按标准解析的卡片或服务器数据。",
    suggestion: "请刷新页面状态后重试；若反复出现请重启设备。"
  },
  msg_too_large: {
    key: "msg_too_large",
    category: "card",
    title: "单次数据超出上限",
    message: "要发送的卡片管理数据超过了单包传输上限。",
    suggestion: "请缩短昵称或确认激活码长度正常后重试。"
  },
  not_supported: {
    key: "not_supported",
    category: "bridge",
    title: "当前环境暂不支持",
    message: "当前系统或实体卡暂不支持此项操作。",
    suggestion: "请核实卡片型号支持情况或更新系统版本。"
  },
  conn_reset: {
    key: "conn_reset",
    category: "network",
    title: "连接被对方重置",
    message: "与服务或运营商平台的通信被中途断开。",
    suggestion: "请检查网络并先刷新号码列表确认状态后再重试。"
  },
  bad_fd: {
    key: "bad_fd",
    category: "card",
    title: "卡片逻辑通道已关闭",
    message: "操作期间卡片会话被意外回收。",
    suggestion: "请重新点击刷新后再执行操作。"
  },

  /* 11. ScanKit & Pasteboard errors */
  scan_unavailable: {
    key: "scan_unavailable",
    category: "scan",
    title: "暂无法调起系统扫码",
    message: "当前环境未提供系统扫码服务，已自动切换为手动粘贴模式。",
    suggestion: "请复制运营商激活码后点击粘贴按钮直接填入。"
  },
  scan_cancelled: {
    key: "scan_cancelled",
    category: "scan",
    title: "已取消扫码",
    message: "未扫描到新的二维码。",
    suggestion: "可重新点击扫码，或直接粘贴激活码。"
  },
  scan_failed: {
    key: "scan_failed",
    category: "scan",
    title: "扫码识别失败",
    message: "未能成功完成二维码扫描。",
    suggestion: "请保持光线充足重试，或直接粘贴激活码文字。"
  },
  copy_failed: {
    key: "copy_failed",
    category: "system",
    title: "复制未成功",
    message: "暂时无法访问系统剪贴板。",
    suggestion: "请稍后重试。"
  },
  paste_empty: {
    key: "paste_empty",
    category: "validation",
    title: "剪贴板为空",
    message: "未在剪贴板中读取到激活码文本。",
    suggestion: "请先复制运营商提供的 LPA 激活码后再点击粘贴。"
  },

  /* 12. Fallback */
  unknown: {
    key: "unknown",
    category: "system",
    title: "操作未能完成",
    message: "处理实体 eSIM 请求时遇到异常情况。",
    suggestion: "请稍后刷新页面状态并重试。"
  }
};

export function getEuiccErrorByKey(key: string): EuiccFriendlyError {
  if (key && ERR_CATALOG[key]) {
    return ERR_CATALOG[key];
  }
  return ERR_CATALOG.unknown;
}

export function getEuiccErrorCatalogKeys(): string[] {
  return Object.keys(ERR_CATALOG);
}

function mapErrno(rc: number): EuiccFriendlyError | undefined {
  switch (rc) {
    case -1: return ERR_CATALOG.perm_denied;
    case -2: return ERR_CATALOG.bridge_offline;
    case -5: return ERR_CATALOG.io_error;
    case -9: return ERR_CATALOG.bad_fd;
    case -12: return ERR_CATALOG.oom;
    case -13: return ERR_CATALOG.perm_denied;
    case -16: return ERR_CATALOG.busy;
    case -19: return ERR_CATALOG.no_euicc;
    case -22: return ERR_CATALOG.invalid_request;
    case -28: return ERR_CATALOG.insufficient_nvram;
    case -32: return ERR_CATALOG.send_failed;
    case -36: return ERR_CATALOG.sock_path_too_long;
    case -71: return ERR_CATALOG.proto_error;
    case -90: return ERR_CATALOG.msg_too_large;
    case -95: return ERR_CATALOG.not_supported;
    case -104: return ERR_CATALOG.conn_reset;
    case -110: return ERR_CATALOG.timeout;
    case -111: return ERR_CATALOG.conn_refused;
    case -113: return ERR_CATALOG.host_unreachable;
    default: return undefined;
  }
}

function mapHttpStatus(status: number): EuiccFriendlyError | undefined {
  if (status === 400) return ERR_CATALOG.http_bad_request;
  if (status === 401 || status === 403) return ERR_CATALOG.http_unauthorized;
  if (status === 404) return ERR_CATALOG.http_not_found;
  if (status === 408) return ERR_CATALOG.timeout;
  if (status === 429) return ERR_CATALOG.http_rate_limited;
  if (status >= 500 && status <= 599) return ERR_CATALOG.http_server_error;
  return undefined;
}

function mapEs10Result(es10Rc: number, op: string): EuiccFriendlyError | undefined {
  if (es10Rc === 0) return undefined;
  if (op === "delete" && es10Rc === 2) return ERR_CATALOG.delete_enabled_forbidden;
  if (op === "enable" && es10Rc === 2) return ERR_CATALOG.es10_wrong_state_enable;
  if (op === "disable" && es10Rc === 2) return ERR_CATALOG.es10_wrong_state_disable;
  if (es10Rc === 1) return ERR_CATALOG.es10_not_found;
  if (es10Rc === 3) return ERR_CATALOG.es10_policy_disallowed;
  if (es10Rc === 4) return ERR_CATALOG.es10_wrong_reenable;
  if (es10Rc === 5) return ERR_CATALOG.es10_cat_busy;
  return ERR_CATALOG.es10_undefined;
}

function mapBppReason(cmdId: number, reason: number): EuiccFriendlyError | undefined {
  /* Note: euicc_lpa_core.c mock card emits cmd=4 reason=3 when profile table/NVM is exhausted */
  if (cmdId === 4 && reason === 3) return ERR_CATALOG.profile_slots_full;
  switch (reason) {
    case 1: return ERR_CATALOG.bpp_invalid_input;
    case 2: return ERR_CATALOG.bpp_invalid_sig;
    case 3: return ERR_CATALOG.bpp_invalid_tx;
    case 4:
    case 5:
    case 6:
    case 15:
    case 16: return ERR_CATALOG.bpp_unsupported_class;
    case 7:
    case 8: return ERR_CATALOG.bpp_scp_error;
    case 9: return ERR_CATALOG.bpp_iccid_exists;
    case 10: return ERR_CATALOG.insufficient_nvram;
    case 11: return ERR_CATALOG.download_interrupted;
    case 12: return ERR_CATALOG.bpp_pe_error;
    case 14: return ERR_CATALOG.bpp_iccid_mismatch;
    case 17: return ERR_CATALOG.confirm_code_rejected;
    case 18: return ERR_CATALOG.bpp_invalid_cert;
    case 19:
    case 20: return ERR_CATALOG.bpp_unsupported_algo;
    default: return ERR_CATALOG.bpp_pe_error;
  }
}

function mapSwHex(swHex: string): EuiccFriendlyError | undefined {
  const sw = String(swHex || "").trim().toUpperCase();
  if (sw === "6700") return ERR_CATALOG.sw_wrong_length;
  if (sw === "6982") return ERR_CATALOG.sw_security_denied;
  if (sw === "6985") return ERR_CATALOG.sw_condition_not_sat;
  if (sw === "6A80") return ERR_CATALOG.sw_wrong_data;
  if (sw === "6A82") return ERR_CATALOG.sw_app_not_found;
  if (sw === "6A84") return ERR_CATALOG.sw_not_enough_memory;
  if (sw === "6D00" || sw === "6E00") return ERR_CATALOG.atr_unsupported;
  if (sw === "6F00") return ERR_CATALOG.io_error;
  return undefined;
}

export function mapEuiccError(ctx: EuiccErrorContext): EuiccFriendlyError {
  const raw = String(ctx.errText || "").trim();
  const op = String(ctx.op || "");

  /* 1. Explicit ScanKit codes */
  if (typeof ctx.scanCode === "number") {
    if (ctx.scanCode === 1000500002) return ERR_CATALOG.scan_cancelled;
    if (ctx.scanCode === 1000500001 || ctx.scanCode === 401) return ERR_CATALOG.scan_failed;
    if (op === "scan") return ERR_CATALOG.scan_unavailable;
  }

  /* 2. Exact catalog key hits */
  if (raw.length > 0 && ERR_CATALOG[raw]) {
    return ERR_CATALOG[raw];
  }
  if (raw === "prefix_must_be_LPA:1$") {
    return ERR_CATALOG.prefix_must_be_LPA;
  }

  /* 3. ES10c card result code takes priority over generic rc=0 */
  if (typeof ctx.es10Rc === "number" && ctx.es10Rc > 0) {
    const m = mapEs10Result(ctx.es10Rc, op);
    if (m) return m;
  }

  /* 4. Structured BPP error reason (direct fields or parsed from euicc_es9plus.c string) */
  if (typeof ctx.bppReason === "number" && ctx.bppReason > 0) {
    const m = mapBppReason(typeof ctx.bppCmdId === "number" ? ctx.bppCmdId : -1, ctx.bppReason);
    if (m) return m;
  }
  const bppMatch = /cmd\s*=\s*(-?\d+)\s+reason\s*=\s*(-?\d+)/i.exec(raw);
  if (bppMatch) {
    const cmdId = Number(bppMatch[1]);
    const reason = Number(bppMatch[2]);
    if (reason > 0) {
      const m = mapBppReason(cmdId, reason);
      if (m) return m;
    } else {
      if (typeof ctx.rc === "number" && ctx.rc < 0) {
        const byErrno = mapErrno(ctx.rc);
        if (byErrno) return byErrno;
      }
      return ERR_CATALOG.download_interrupted;
    }
  }

  /* 5. ISO-7816 SW1-SW2 status word */
  if (ctx.swHex) {
    const m = mapSwHex(ctx.swHex);
    if (m) return m;
  }

  /* 6. Parse euicc_es9plus.c human-ish error_detail patterns WITHOUT leaking raw rc/HTTP numbers */
  if (raw.length > 0) {
    if (raw.indexOf("确认码校验被芯片拒绝") >= 0 || raw.indexOf("PrepareDownload error") >= 0) {
      return ERR_CATALOG.confirm_code_rejected;
    }
    if (raw.indexOf("需要填写确认码") >= 0) {
      return ERR_CATALOG.confirm_code_required;
    }
    if (raw.indexOf("激活码格式无效") >= 0) {
      return ERR_CATALOG.prefix_must_be_LPA;
    }
    if (raw.indexOf("打开 ISD-R 逻辑通道失败") >= 0) {
      const rcM = /rc\s*=\s*(-?\d+)/i.exec(raw);
      if (rcM) {
        const innerRc = Number(rcM[1]);
        if (innerRc === -19) return ERR_CATALOG.no_euicc;
        if (innerRc === -16) return ERR_CATALOG.busy;
        if (innerRc === -13 || innerRc === -1) return ERR_CATALOG.perm_denied;
        if (innerRc === -110) return ERR_CATALOG.timeout;
      }
      return ERR_CATALOG.open_isdr_failed;
    }
    if (raw.indexOf("GetEUICCChallenge") >= 0) return ERR_CATALOG.card_challenge_failed;
    if (raw.indexOf("GetEUICCInfo1") >= 0) return ERR_CATALOG.card_info_failed;
    if (raw.indexOf("AuthenticateServer") >= 0) return ERR_CATALOG.card_auth_failed;
    if (raw.indexOf("PrepareDownload") >= 0) return ERR_CATALOG.card_prepare_failed;
    if (raw.indexOf("InitiateAuthentication") >= 0) {
      const hm = /HTTP\s+(\d{3})/i.exec(raw);
      if (hm) {
        const byHttp = mapHttpStatus(Number(hm[1]));
        if (byHttp) return byHttp;
      }
      if (typeof ctx.rc === "number" && ctx.rc === -110) return ERR_CATALOG.timeout;
      if (typeof ctx.rc === "number" && ctx.rc === -95) return ERR_CATALOG.tls_unsupported;
      return ERR_CATALOG.es9_init_failed;
    }
    if (raw.indexOf("AuthenticateClient") >= 0) {
      const hm = /HTTP\s+(\d{3})/i.exec(raw);
      if (hm) {
        const byHttp = mapHttpStatus(Number(hm[1]));
        if (byHttp) return byHttp;
      }
      return ERR_CATALOG.es9_auth_failed;
    }
    if (raw.indexOf("获取 BPP 失败") >= 0) {
      const hm = /HTTP\s+(\d{3})/i.exec(raw);
      if (hm) {
        const byHttp = mapHttpStatus(Number(hm[1]));
        if (byHttp) return byHttp;
      }
      return ERR_CATALOG.es9_bpp_failed;
    }
    if (raw.indexOf("缺少 transactionId") >= 0) return ERR_CATALOG.es9_missing_tx;
    if (raw.indexOf("认证字段解析失败") >= 0 || raw.indexOf("客户端认证应答解析失败") >= 0) {
      return ERR_CATALOG.es9_parse_failed;
    }
    if (raw.indexOf("缺少 boundProfilePackage") >= 0) return ERR_CATALOG.es9_bpp_missing;
    if (raw.indexOf("BPP Base64 解码失败") >= 0) return ERR_CATALOG.es9_bpp_decode_failed;
    if (raw.indexOf("写入芯片失败") >= 0) return ERR_CATALOG.download_interrupted;
    if (raw.indexOf("ATR") >= 0 || raw.indexOf("atr") >= 0) return ERR_CATALOG.atr_unsupported;
  }

  /* 7. Explicit HTTP status */
  if (typeof ctx.httpStatus === "number" && ctx.httpStatus > 0) {
    const byHttp = mapHttpStatus(ctx.httpStatus);
    if (byHttp) return byHttp;
  }

  /* 8. Negative POSIX -errno */
  if (typeof ctx.rc === "number" && ctx.rc < 0) {
    if (ctx.rc === -13 && op === "download" && ctx.step === 2) {
      return ERR_CATALOG.confirm_code_rejected;
    }
    if (ctx.rc === -28 || (op === "download" && ctx.rc === -12)) {
      return ctx.rc === -28 ? ERR_CATALOG.insufficient_nvram : ERR_CATALOG.oom;
    }
    const m = mapErrno(ctx.rc);
    if (m) return m;
  }

  if (op === "download" && typeof ctx.step === "number" && ctx.step >= 1 && ctx.step <= 3) {
    return ERR_CATALOG.download_interrupted;
  }

  return ERR_CATALOG.unknown;
}

export function formatEuiccErrorSummary(err: EuiccFriendlyError): string {
  return err.title + "：" + err.message;
}
