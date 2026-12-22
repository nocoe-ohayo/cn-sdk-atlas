# examples

一键演示，合成工程从扫到对账全流程：

```bash
python3 examples/run_demo.py
```

没装 cn-sdk-atlas 也能跑，脚本自己拿仓库根目录当
PYTHONPATH。产物（修好的申报表）默认写临时目录，
想指定就跟个路径：`python3 examples/run_demo.py /tmp/out`。

`sample-app/` 是假工程：`android/app/build.gradle` 和
`ios/Podfile.lock` 里极光、友盟统计、Bugly 三家，
坐标和 pod 名是真的，工程不存在。`declared.csv`
是故意填错的申报表，漏了 Bugly、友盟隐私链接空着，
演示第 3 步 check 就该红（exit 1），第 4 步 `--fix`
修好，第 5 步再对就绿了。

两边版本号故意没对齐（Android Bugly 4.1.0、iOS
2.6.1），所以扫出来带多版本警告，version 留空。
真工程里跨平台版本不一样太常见了，这警告不是
演示翻车，是工具在干活。

每步 exit code 脚本都验，跟预期对不上它自己先
报错退出。演示跟工具行为脱节了宁可当场红。
