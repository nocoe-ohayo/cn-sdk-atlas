# contributing

补数据最有用，新 SDK、错的指纹、漏掉的 .so / meta-key 都行。
mostly i need data, not code.

## adding an sdk

1. add an entry to the `sdks` array in `data/sdks.json`, copy the
   shape of the existing ones: `id`, `name_zh`, `name_en`, `vendor`,
   `category`, `package_prefixes`, `so_files`, `meta_data_keys`,
   `data_types`, `purpose`, `privacy_url`, `privacy_url_scope`
   (`sdk`/`portal`/`none` — don't mark a portal root path as `sdk`).
2. run `python3 scripts/build_search.py`. the dataset lives in three
   places (repo, pip package, browser pages) plus the search page's
   `docs/search-data.json` — the script syncs all of them from
   `data/sdks.json`, don't hand-copy. CI runs it with `--check` and
   fails if anything drifted.
3. at least one fingerprint that can actually match, package prefix
   if you can get it.
4. link a source in the pr — integration docs, or a jadx /
   `aapt dump xmltree` screenshot. no source, i probably won't
   merge it: a wrong fingerprint makes somebody file a wrong
   declaration.
5. `python3 -m unittest discover -s tests`

small things that bite: don't use a too-wide prefix (`com.tencent`
matches half of tencent), the same prefix can't sit on two sdks
(a test catches that), and `data_types` should only be what the
sdk's own privacy doc claims — unsure, write less.

## ios lockfile aliases

`scan` also reads `Podfile.lock` / `Package.resolved` /
`Cartfile.resolved`. the alias table (pod name / spm identity /
repo -> sdk id) lives in `cn_sdk_atlas/ios.py`, not the dataset.
adding one: same rule as fingerprints, link the vendor's
integration doc showing that exact pod/package name. shared
base pods (`JCore`, `AMapFoundation`, `MOBFoundation`) stay
unmapped on purpose — they don't say which sdk was integrated.
