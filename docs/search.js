"use strict";
// SDK 搜索/过滤的纯逻辑，页面渲染在 search.html 里。
// 数据来自 search-data.json（scripts/build_search.py 从 data/sdks.json 生成），
// 这里不写死任何 SDK，数据集加一条搜索页自动多一条。
// node 里也能 require，测试就是这么测的（跟 scanner.js 一个路子）。

// 类别和数据类型的中文名。只是显示用，过滤还是按英文 key 走；
// 数据集里冒出没见过的新 key 就原样显示，不会把条目吞掉。
const CATEGORY_LABELS = {
  ads: "广告", ads_mediation: "广告聚合", analytics: "统计分析",
  auth: "账号认证", crash: "崩溃监控", device_id: "设备标识",
  hardening: "加固", im: "即时通讯", map: "地图定位", payment: "支付",
  platform: "平台服务", push: "消息推送", rtc: "音视频", security: "安全风控",
  social: "社交分享", speech: "语音", storage: "云存储", webview: "WebView",
};

// data_types 是数据集里记的「收集什么数据」，不是 manifest 权限清单。
// location / phone_number 这种大概率对应一个运行时权限，但到底要不要、
// 要哪个，以 SDK 接入文档和你实际开的功能为准，这里只负责筛。
const DATA_TYPE_LABELS = {
  account: "账号信息", ad_id: "广告标识", app_list: "应用列表",
  app_usage: "应用使用情况", audio: "音频", behavior: "行为数据",
  browsing: "浏览记录", cell_info: "基站信息", crash_log: "崩溃日志",
  device_id: "设备标识", device_model: "设备型号", files: "文件",
  location: "位置", network: "网络信息", payment: "支付信息",
  phone_number: "手机号", push_token: "推送标识",
  social_account: "社交账号", wifi_info: "Wi-Fi 信息",
};

const SCOPE_LABELS = {
  sdk: "SDK 专属隐私页",
  portal: "厂商隐私门户（非专属页）",
  none: "隐私链接未核实",
};

function label(map, key) {
  return map[key] ? map[key] + " (" + key + ")" : key;
}

// 一条 SDK 能被搜到的全部文本。名称/厂商/类别/用途/隐私链接/指纹都算，
// 搜 "umeng.com"、"cn.jpush"、"libBugly" 这种也得中。
function haystack(sdk) {
  return [
    sdk.id, sdk.name_zh, sdk.name_en, sdk.vendor, sdk.category,
    CATEGORY_LABELS[sdk.category] || "", sdk.purpose, sdk.privacy_url,
    sdk.privacy_url_scope,
    (sdk.data_types || []).join(" "),
    (sdk.data_types || []).map(t => DATA_TYPE_LABELS[t] || "").join(" "),
    (sdk.package_prefixes || []).join(" "),
    (sdk.so_files || []).join(" "),
    (sdk.meta_data_keys || []).join(" "),
  ].join("\n").toLowerCase();
}

// filters: {q, category, vendor, dataType, scope}，空字符串 = 不筛这一项。
// q 按空格拆词，全部命中才算（"腾讯 推送" 找腾讯系推送），大小写不管。
function filterSdks(sdks, filters) {
  const f = filters || {};
  const tokens = (f.q || "").toLowerCase().split(/\s+/).filter(Boolean);
  return sdks.filter(sdk => {
    if (f.category && sdk.category !== f.category) return false;
    if (f.vendor && sdk.vendor !== f.vendor) return false;
    if (f.dataType && !(sdk.data_types || []).includes(f.dataType))
      return false;
    if (f.scope && sdk.privacy_url_scope !== f.scope) return false;
    if (tokens.length) {
      const hay = haystack(sdk);
      if (!tokens.every(t => hay.includes(t))) return false;
    }
    return true;
  });
}

function sortSdks(sdks, by) {
  const out = sdks.slice();
  const key = {
    name: s => s.name_zh + s.name_en,
    vendor: s => s.vendor + s.name_zh,
    category: s => s.category + s.name_zh,
  }[by];
  // by 为空/不认识就保持数据集原序，别自作主张
  if (key) out.sort((a, b) => key(a).localeCompare(key(b), "zh-CN"));
  return out;
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { filterSdks, sortSdks, haystack, label,
                     CATEGORY_LABELS, DATA_TYPE_LABELS, SCOPE_LABELS };
}
