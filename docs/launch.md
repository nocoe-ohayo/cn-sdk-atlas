# launch 草稿（没发，别直接抄去发）

推广文案草稿，数字是 0.32.0 时的实测：63 个 SDK、
532 tests。发之前数字对一遍，过期就改。渠道别
一次全铺，先挑一个发，看反馈再说。建议顺序：
V2EX 先（中文开发者、申报这事他们真疼），有反馈
再 Show HN，X 顺手发。

发之前 checklist：

- [ ] 真录一段演示：`python3 examples/run_demo.py`
      从头跑到尾，真实录屏，不拼图不模拟
- [ ] 浏览器版链接自己点一遍能开，拖个 apk 能扫
- [ ] README 里的命令逐条复制跑一遍，别发出去才发现错
- [ ] 数字对一遍：SDK 数、tests 数、版本号
- [ ] 不写「爆了」「首个」「最强」这种话，没数据别吹

---

## V2EX（中文，主推这个）

标题：

app 上架老被第三方 SDK 清单打回来，我写了个工具扫包生成申报表

正文：

上架被拒，理由很熟：第三方 SDK 清单没填对。哪个
SDK、哪家公司、收集什么数据、隐私政策链接，一列
一列填。最烦的是我自己都不知道包里到底塞了什么，
以前接的、别人接的、某个 aar 偷偷带进来的，全靠
猜。猜错就继续被拒。

所以写了 cn-sdk-atlas。把 apk/aab 丢给它，扫一遍
告诉你里面大概率有哪些国产 SDK（友盟、极光、穿山甲、
Bugly、个推、高德这批，数据集里 63 个），顺便直接
生成要交的申报表，markdown/csv/docx 都有。

没包也能扫依赖清单：Podfile.lock、gradle.lockfile、
build.gradle、pubspec.lock、package.json、oh-package、
Unity 的 manifest、Bazel 的 maven_install、桌面的
csproj/vcpkg/conanfile，还有 R8 的 mapping.txt（混淆
包靠原始类名认）和源码 AndroidManifest.xml。丢工程
目录进去全合并扫。

申报表填完还能对账：check 拿你填的表跟扫出来的对，
漏报 exit 1，字段空着也红，--fix 直接把修好的表
写出来。隐私政策正文也能对，只提品牌名（「我们使用
友盟」）不算申报具体 SDK，照样红。两个版本 diff
能看新版偷偷多了哪个 SDK、哪个权限、哪个域名。

丑话写前面：指纹匹配不是铁证。混淆/加固过的包会
漏，清单证明构建图里有它、不证明链进了上架包，
生成的表改一改核对完再交，别直接交。低置信的候选
单独一节，不跟正式清单混。

纯 python 没依赖，3.10+ 就行。浏览器版也有，文件
不上传本地扫。

仓库：https://github.com/nocoe-ohayo/cn-sdk-atlas
浏览器版：https://nocoe-ohayo.github.io/cn-sdk-atlas/

想先看效果仓库里有个一键演示，合成工程从扫到对账
六步真跑：python3 examples/run_demo.py

缺哪个 SDK 或者指纹错了，开 issue 告诉我，数据集
就是照公开文档攒的，肯定有漏。

---

## Show HN（英文）

Title:

Show HN: cn-sdk-atlas – find which Chinese SDKs are inside your APK/IPA

Text:

Chinese app stores make you declare every third-party
SDK in your app: name, vendor, purpose, what personal
data it collects, privacy policy link. Get one wrong
and the submission bounces. The annoying part is not
knowing what's actually in your own binary — SDKs a
teammate added two years ago, ones bundled inside
another SDK's aar.

cn-sdk-atlas scans an APK/AAB/IPA (or a dependency
file: Podfile.lock, gradle.lockfile, pubspec.lock,
package.json, Unity manifest, Bazel maven_install,
csproj/vcpkg/conanfile, R8 mapping.txt, source
AndroidManifest.xml) against a fingerprint dataset of
63 Chinese SDKs (Umeng, JPush, Pangle, Bugly, Getui,
AMap, WeChat, Alipay, Agora...) and generates the
declaration table stores ask for (markdown/csv/docx).

It also diffs two versions (new SDK / permission /
hardcoded domain), checks your filled declaration
against the scan field by field, and drafts Apple
App Privacy / Google Data safety labels.

Honest limits: fingerprint matching, not proof.
Obfuscated/hardened APKs will miss things, a lockfile
proves it's in the build graph, not that it linked
into the shipped target. Low-confidence candidates
are reported separately, never mixed into the table.

Pure Python, no dependencies. There's also a browser
version that scans locally, nothing uploaded:
https://nocoe-ohayo.github.io/cn-sdk-atlas/

Repo: https://github.com/nocoe-ohayo/cn-sdk-atlas

One-command demo with a synthetic project:
python3 examples/run_demo.py

---

## X（英文，短的）

your app got rejected again because the third-party SDK declaration was wrong?

cn-sdk-atlas scans your apk/ipa/lockfiles, tells you which chinese sdks are actually inside (umeng, jpush, pangle, bugly... 63 in the dataset), and generates the declaration table. check mode diffs your filled table against the scan, missing sdk = exit 1.

pure python, no deps. browser version scans locally, nothing uploaded.

https://github.com/nocoe-ohayo/cn-sdk-atlas

（配图：真录屏跑 examples/run_demo.py，或者浏览器版扫包截图。别用渲染图。）

---

## 掘金/知乎（中文长文提纲，要写再展开）

标题方向：第三方 SDK 申报老被打回来，我把扫包+生成
申报表+对账做成了一个工具

提纲：

1. 被拒的真实场景：清单五列，填错打回来，自己都
   不知道包里有啥
2. 指纹怎么认：包名前缀、.so、meta-key、组件类名，
   双证据才 high，低置信单独列
3. 没包怎么办：各平台依赖清单逐个说，锁文件和声明
   版的区别，版本约束照实写不编
4. 对账：漏报、字段空缺、只提品牌不算、--fix 修表
5. 丑话：混淆漏报、清单≠链进上架包、数据集照公开
   文档攒的没逐个实测
6. 演示：examples/run_demo.py 六步，贴真输出
