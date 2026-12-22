# 发 PyPI 的步骤

先说清：**现在还没发。** 0.5.0 的 wheel 已经在本地 build 出来了，
上传前照下面步骤 twine check 一遍、干净 venv 里装 wheel 跑一遍 CLI。
上传要用我自己的
PyPI 账号 token，这一步谁也替不了我，token 更不能贴进仓库、issue 或者
聊天里。下面的命令都是我自己在自己机器上跑的。

## 0. 先确认名字还在

`cn-sdk-atlas` 这个名字在 PyPI 上要是已经被别人占了，上传会直接被拒，
那就得改名（`pyproject.toml` 的 `name`），别硬传。传之前搜一下
pypi.org 上有没有同名项目。还有个坑：同一个版本号传过一次就不能再传，
文件删了也不行，传错了只能升版本号重来。

## 1. 升版本号，两个地方一起改

- `pyproject.toml` 的 `version`
- `cn_sdk_atlas/__init__.py` 的 `__version__`

测试里有条专门盯着这俩对不对得上，对不上直接红。

## 2. 数据没漂移，测试全绿

```bash
python3 scripts/build_search.py --check
python3 -m unittest discover -s tests
```

## 3. build + twine check

```bash
python3 -m pip install --upgrade build twine
rm -rf dist/
python3 -m build
python3 -m twine check dist/*
```

`twine check` 过了只说明元数据格式没问题（README 能渲染、字段合法），
不代表传得上去。

## 4. 干净 venv 里装 wheel 验一遍

别在开发环境里验，那儿有源码目录兜底，wheel 里丢了 `sdks.json`
都发现不了：

```bash
python3 -m venv /tmp/atlas-check
/tmp/atlas-check/bin/pip install dist/cn_sdk_atlas-*.whl
cd /tmp
/tmp/atlas-check/bin/cn-sdk-atlas --version
/tmp/atlas-check/bin/cn-sdk-atlas list | tail -1
/tmp/atlas-check/bin/cn-sdk-atlas scan your-app.apk
```

`list` 能列出 63 条、扫包有输出，才算包是完整的。

## 5. 先传 TestPyPI 练一遍（强烈建议）

TestPyPI 是单独的站，账号和 token 都和正式站分开，在
test.pypi.org 注册、开 2FA、建一个 token（scope 先选整个账号，
项目建好之后换成只给这个项目的）：

```bash
python3 -m twine upload --repository testpypi dist/*
python3 -m venv /tmp/atlas-testpypi
/tmp/atlas-testpypi/bin/pip install \
  --index-url https://test.pypi.org/simple/ cn-sdk-atlas
/tmp/atlas-testpypi/bin/cn-sdk-atlas --version
```

页面上看看 README 渲染、链接、分类对不对。没问题再传正式站。

## 6. 传正式 PyPI

pypi.org 注册、开 2FA、Account settings → API tokens 建 token。
第一次传新项目只能用账号级 token；项目建好之后立刻换一个
只绑 `cn-sdk-atlas` 的 project-scoped token，旧的删掉。

```bash
python3 -m twine upload dist/*
# username 填 __token__，password 填整个 token（pypi- 开头那串）
```

或者把 token 放进 `~/.pypirc`，但那个文件权限改成 600，
更不要提交进 git。

## 7. 传完验证 + 打 tag

```bash
python3 -m venv /tmp/atlas-pypi
/tmp/atlas-pypi/bin/pip install cn-sdk-atlas
/tmp/atlas-pypi/bin/cn-sdk-atlas --version
git tag v0.5.0 && git push origin v0.5.0
```

然后在 GitHub 上发个 Release，把 `dist/` 里的 wheel 和 sdist 挂上去。
README 里「我还没传 PyPI」那句也记得删掉，传了就别装没传。

以后想省事可以配 PyPI 的 Trusted Publishing（GitHub Actions OIDC，
不用存 token），但那得先在 PyPI 后台把这个仓库登记成 publisher，
第一次还是得手动来。
