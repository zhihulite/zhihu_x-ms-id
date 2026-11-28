"""
Flask /checkid —— 拿 x-ms-id 请求知乎
- 成功 -> 200
- 失败 -> 403

【做法】（完整文档：数字联盟设备ID还原.md 第 15 节）
  1. 抓包真机知乎 App 搜索页请求（GET https://api.zhihu.com/search_v3?...）；
  2. 把抓到的完整请求头原样写进本文件 HEADERS（z_c0/x-zse-96/x-at-df-if/
     x-udid/x-suger/cookie 等一个不能少），URL 带 query 原样保留
     （x-zse-96 与 URL/参数绑定，不能改参数）；
  3. `python checkid.py` 起服务（0.0.0.0:5000），访问
     http://127.0.0.1:5000/checkid?ms_id=<待验证ID>
     —— 待验证 ID 无条件覆盖 x-ms-id 头后转发知乎：
        知乎 200 且 body 含 data/paging -> 200 ID 有效
        否则 -> 403 失败错误码
  ⚠ 会话头约 5 天过期。自证会话是否存活 = 把抓包原 ID 传入 ms_id 参数；
    原样 ID 都 403 说明会话头过期，需重新抓包刷新 HEADERS。
  【自证会话】把你抓包得到的原 ms_id 作为 ms_id 参数传入；原样 ID 都 403
    说明会话头过期，需重新抓包刷新 HEADERS。
"""

from flask import Flask, request, jsonify
import requests, json

app = Flask(__name__)

# 抓包原样 URL（含 query 串，逐字节保留——x-zse-96 签名与它绑定）
ZHIHU_URL = ("https://api.zhihu.com/search_v3"
             "?gk_version=gz-gaokao"
             "&q=%E5%93%88%E5%93%88%E5%93%88"
             "&t=general"
             "&search_source=Normal"
             "&is_real_time=0"
             "&correction=1"
             "&advert_count="
             "&show_all_topics=0"
             "&pin_flow=false"
             "&restricted_scene="
             "&restricted_field="
             "&restricted_value="
             "&entry=main"
             "&offset=0"
             "&limit=20"
             "&lc_idx=0"
             "&zhida_source=ai_search_general")

# 2026-10-07 真机抓包（OnePlus PKR110 / Android 16 / 知乎 11.10.0）
# x-ms-id 不内置：无条件按 ?ms_id= 输入覆盖
HEADERS = {
    "x-client-info": "react-native/amadeus-rn/2.611.0",
    "x-api-version": "3.0.91",
    "x-search-id": "e2cc9bec28ef4fa89316b75d84866766",
    "x-b3-traceid": "c32551f7531641ff8a482e0ba4c9605c",
    "x-client-ri": "2014207544",
    "x-page-id": "68",
    "user-agent": ("com.zhihu.android/Futureve/11.10.0 Mozilla/5.0 (Linux; Android 16; "
                   "PKR110 Build/AP3A.240617.008; wv) AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Version/4.0 Chrome/57.0.1000.10 Mobile Safari/537.36"),
    "x-app-version": "11.10.0",
    "x-app-za": ("OS=Android&Release=16&Model=PKR110&VersionName=11.10.0&VersionCode=41012"
                 "&Product=com.zhihu.android&Width=1264&Height=2640"
                 "&Installer=OPPO%E8%BD%AF%E4%BB%B6%E5%95%86%E5%BA%97"
                 "&DeviceType=AndroidPhone&Brand=OnePlus"),
    "x-app-bundleid": "com.zhihu.android",
    "x-app-flavor": "oppo",
    "x-app-build": "release",
    "x-network-type": "unknown",
    "x-zst-82": "<抓包填入>",
    "x-zst-81": "<抓包填入>",
    "x-udid": "<抓包填入>",
    "authorization": "Bearer <抓包填入>",
    "x-at-df-if": "<抓包填入：约 1280 字符设备指纹令牌>",
    "cookie": "<抓包填入：BEC/_xsrf/z_c0 等完整 cookie>",
    "x-suger": "<抓包填入：UDID/OAID/地理位置等设备信息>",
    "x-ad": "canvas_version:v=5.1;setting:cad=0",
    "x-zse-96": "<抓包填入：与 URL/参数绑定>",
    "x-zse-93": "101_1_1.0",
}


@app.route("/checkid", methods=["GET"])
def checkid():
    # 无条件覆盖：x-ms-id 只来自输入，缺输入直接 400
    ms_id = request.args.get("ms_id", "").strip()
    if not ms_id:
        return jsonify({"ok": False, "msg": "缺少 ms_id 参数"}), 400

    headers = dict(HEADERS)
    headers["x-ms-id"] = ms_id

    try:
        resp = requests.get(ZHIHU_URL, headers=headers, timeout=15)
    except Exception:
        return jsonify({"ok": False, "msg": "失败"}), 403

    if resp.status_code == 200:
        try:
            data = json.loads(resp.text)
        except Exception:
            data = None

        if isinstance(data, dict) and ("data" in data or "paging" in data):
            return jsonify({"ok": True, "msg": "成功"}), 200

    return jsonify({"ok": False, "msg": "失败"}), 403


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
