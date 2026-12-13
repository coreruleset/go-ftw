# Changelog

## [2.8.0](https://github.com/coreruleset/go-ftw/compare/v2.7.0...v2.8.0) (2026-12-13)


### Features

* **quantitative:** add --placement flag for path and header payloads ([#674](https://github.com/coreruleset/go-ftw/issues/674)) ([d2ab082](https://github.com/coreruleset/go-ftw/commit/d2ab0821016fb108bcc2719c0c12f5ee143e5667))


### Bug Fixes

* **deps:** update module golang.org/x/net to v0.64.0 [security] ([#699](https://github.com/coreruleset/go-ftw/issues/699)) ([e5d7490](https://github.com/coreruleset/go-ftw/commit/e5d7490888b4ad4207e0a3336dcedca5b6251bdb))

## [2.7.0](https://github.com/coreruleset/go-ftw/compare/v2.6.2...v2.7.0) (2026-11-23)


### Features

* **test:** support v3 payload/template test format ([#686](https://github.com/coreruleset/go-ftw/issues/686)) ([2da0b00](https://github.com/coreruleset/go-ftw/commit/2da0b00176303d6e14c4d3cfd710acb9a082ee09))


### Bug Fixes

* **deps:** migrate ftw-tests-schema from v2 to v3 ([#685](https://github.com/coreruleset/go-ftw/issues/685)) ([b19dcc0](https://github.com/coreruleset/go-ftw/commit/b19dcc032761b428e955ca2a5d87bd6392c7ecb7))
* **deps:** update module golang.org/x/net to v0.60.0 [security] ([#678](https://github.com/coreruleset/go-ftw/issues/678)) ([9fe6faa](https://github.com/coreruleset/go-ftw/commit/9fe6faa2ed827a8fa9c9bc763a8a7ffa7f843f5d))
* **deps:** update module golang.org/x/net to v0.62.0 [security] ([#688](https://github.com/coreruleset/go-ftw/issues/688)) ([7ce9856](https://github.com/coreruleset/go-ftw/commit/7ce9856a933049906a4fa3d72ad6d5e053fe0b6a))
* **waflog:** handle half-written and repeated marker lines ([#694](https://github.com/coreruleset/go-ftw/issues/694)) ([72dbcc2](https://github.com/coreruleset/go-ftw/commit/72dbcc2982234407b1e7ee8a9aad69e64e0e61b4))

## [2.6.2](https://github.com/coreruleset/go-ftw/compare/v2.6.1...v2.6.2) (2026-10-26)


### Bug Fixes

* **runner:** name test file and id in stage errors ([#682](https://github.com/coreruleset/go-ftw/issues/682)) ([886bd6e](https://github.com/coreruleset/go-ftw/commit/886bd6e0b428ef9e25d91d770b9b1a6c97ab0a27))

## [2.6.1](https://github.com/coreruleset/go-ftw/compare/v2.6.0...v2.6.1) (2026-10-07)


### Bug Fixes

* **deps:** update module github.com/corazawaf/coraza/v3 to v3.8.1 [security] ([#675](https://github.com/coreruleset/go-ftw/issues/675)) ([9334419](https://github.com/coreruleset/go-ftw/commit/93344198cd87bc746de1a8903eeafd1cfa69b875))
* **deps:** update module github.com/coreruleset/ftw-tests-schema/v2 to v3 in go.mod ([#672](https://github.com/coreruleset/go-ftw/issues/672)) ([737f712](https://github.com/coreruleset/go-ftw/commit/737f7123aa46c1e6d1049220322e0ec4be31db73))
* **ftwhttp:** reject raw CR/LF characters in header values ([#670](https://github.com/coreruleset/go-ftw/issues/670)) ([4234c3e](https://github.com/coreruleset/go-ftw/commit/4234c3e02166e57fdd3574e6a9a07ae2f1513630))

## [2.6.0](https://github.com/coreruleset/go-ftw/compare/v2.5.0...v2.6.0) (2026-09-20)


### Features

* **quantitative:** add --threshold and multi-rule --rule support ([#656](https://github.com/coreruleset/go-ftw/issues/656)) ([83f941c](https://github.com/coreruleset/go-ftw/commit/83f941c6f55715c9d8c8f9374defc1a6b915607c))


### Bug Fixes

* **deps:** update all major dependencies to v3 in .github/workflows/release.yml ([#667](https://github.com/coreruleset/go-ftw/issues/667)) ([7f24117](https://github.com/coreruleset/go-ftw/commit/7f2411793c10b34d0d7d17c598e77546a372ba9e))
* **deps:** update module golang.org/x/net to v0.56.0 [security] ([#654](https://github.com/coreruleset/go-ftw/issues/654)) ([163e779](https://github.com/coreruleset/go-ftw/commit/163e779574c4b32cb640c620fbf89650ba11d81e))
* **deps:** update module golang.org/x/net to v0.58.0 in go.mod ([#665](https://github.com/coreruleset/go-ftw/issues/665)) ([32878e6](https://github.com/coreruleset/go-ftw/commit/32878e6b5c97d8d458327afcee98527b2ff3c0a8))
* fail instead of skipping unparseable test files ([#661](https://github.com/coreruleset/go-ftw/issues/661)) ([8b20bbd](https://github.com/coreruleset/go-ftw/commit/8b20bbd95a369507bd8540556f7e5d0c08624e90)), closes [#660](https://github.com/coreruleset/go-ftw/issues/660)
* **output:** emit valid GitHub Actions workflow commands for -o github ([#664](https://github.com/coreruleset/go-ftw/issues/664)) ([067f6c0](https://github.com/coreruleset/go-ftw/commit/067f6c09ef86b6499a2cdbdf4f6f34f81988bee7))
