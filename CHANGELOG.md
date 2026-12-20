## [1.1.2](https://github.com/Merkleye/dnstwist/compare/v1.1.1...v1.1.2) (2026-12-20)

### Bug Fixes

* **release:** cut a patch release for dependency updates ([#43](https://github.com/Merkleye/dnstwist/issues/43)) ([f702a6c](https://github.com/Merkleye/dnstwist/commit/f702a6ceb50db3561d123c6e9a62a87219666ffa)), references [#42](https://github.com/Merkleye/dnstwist/issues/42)

### Dependencies

* **deps:** lock file maintenance ([#26](https://github.com/Merkleye/dnstwist/issues/26)) ([f69267a](https://github.com/Merkleye/dnstwist/commit/f69267ab78c2ac9ebbb3d18f2ac28a343d8739ea))
* **deps:** update dependency @semantic-release/github to v12.0.10 ([#28](https://github.com/Merkleye/dnstwist/issues/28)) ([bbedbc8](https://github.com/Merkleye/dnstwist/commit/bbedbc82dbdb5b55afecd4c6bde11e8238d22609))
* **deps:** update dependency conventional-changelog-conventionalcommits to v10 ([#25](https://github.com/Merkleye/dnstwist/issues/25)) ([f924dba](https://github.com/Merkleye/dnstwist/commit/f924dba7ce25a5539cce39bf7868d4901dbbbc09))
* **deps:** update dependency fastapi to v0.162.0 ([#30](https://github.com/Merkleye/dnstwist/issues/30)) ([618c769](https://github.com/Merkleye/dnstwist/commit/618c769ed5711c98b22a07510c658ee1679116db))
* **deps:** update dependency pydantic to v2.14.1 ([#31](https://github.com/Merkleye/dnstwist/issues/31)) ([2b86188](https://github.com/Merkleye/dnstwist/commit/2b861881c23c4bf947fbc4fa08fb979d89cdc47b))
* **deps:** update dependency uvicorn to v0.53.0 ([#27](https://github.com/Merkleye/dnstwist/issues/27)) ([28c7636](https://github.com/Merkleye/dnstwist/commit/28c76363261a0a06ffd9302502431eedd40fd95c))
* **deps:** update dependency uvicorn to v0.54.0 ([#32](https://github.com/Merkleye/dnstwist/issues/32)) ([e959a13](https://github.com/Merkleye/dnstwist/commit/e959a13686a193eff39e5af5727b7be274ab0f19))
* **deps:** upgrade every dependency ahead of the next release ([#42](https://github.com/Merkleye/dnstwist/issues/42)) ([4add0e8](https://github.com/Merkleye/dnstwist/commit/4add0e839da5ba8591e5b41151e08ca47a650142)), references [#33](https://github.com/Merkleye/dnstwist/issues/33)



## Container Image

- `docker pull ghcr.io/merkleye/dnstwist:v1.1.2` — this exact release
- `docker pull ghcr.io/merkleye/dnstwist:v1` — newest 1.x
- `docker pull ghcr.io/merkleye/dnstwist:latest` — newest release

[Package page](https://github.com/merkleye/dnstwist/pkgs/container/dnstwist)

## [1.1.1](https://github.com/Merkleye/dnstwist/compare/v1.1.0...v1.1.1) (2026-09-08)

### Bug Fixes

* **release:** replace the deprecated semantic-release comment options ([#24](https://github.com/Merkleye/dnstwist/issues/24)) ([bdbf9f1](https://github.com/Merkleye/dnstwist/commit/bdbf9f1e8ce56d9651f8f6b33d5c11544bf64334))



## Container Image

- `docker pull ghcr.io/merkleye/dnstwist:v1.1.1` — this exact release
- `docker pull ghcr.io/merkleye/dnstwist:v1` — newest 1.x
- `docker pull ghcr.io/merkleye/dnstwist:latest` — newest release

[Package page](https://github.com/merkleye/dnstwist/pkgs/container/dnstwist)

## [1.1.0](https://github.com/Merkleye/dnstwist/compare/v1.0.0...v1.1.0) (2026-09-08)

### Features

* **release:** attach the SBOM to the release as a downloadable asset ([#23](https://github.com/Merkleye/dnstwist/issues/23)) ([dd5d9bd](https://github.com/Merkleye/dnstwist/commit/dd5d9bd61122f5dbf361af120aa4cc11b4b5f0a2))



## Container Image

- `docker pull ghcr.io/merkleye/dnstwist:v1.1.0` — this exact release
- `docker pull ghcr.io/merkleye/dnstwist:v1` — newest 1.x
- `docker pull ghcr.io/merkleye/dnstwist:latest` — newest release

[Package page](https://github.com/merkleye/dnstwist/pkgs/container/dnstwist)

## 1.0.0 (2026-09-08)

### Features

* dnstwist SBOM asset label ([#21](https://github.com/Merkleye/dnstwist/issues/21)) ([4603f75](https://github.com/Merkleye/dnstwist/commit/4603f75c295ebace6ad54eacbe77c63f320db939))
* import dnstwist sidecar from merkleye/merkleye ([0bd678a](https://github.com/Merkleye/dnstwist/commit/0bd678a331a9689859831a2b4fdbeb0d2da3c908))
* stop resolving registration/MX at generation time, drop /generate/stream ([#6](https://github.com/Merkleye/dnstwist/issues/6)) ([42a012d](https://github.com/Merkleye/dnstwist/commit/42a012d300b6d435b489541b74cc62e331f995b4)), closes [merkleye/merkleye#40](https://github.com/merkleye/merkleye/issues/40)

### Bug Fixes

* README.md ([b576f11](https://github.com/Merkleye/dnstwist/commit/b576f11d2d98deb156a12d2a689202c1642665dc))
* **release:** commit the lockfile npm ci requires ([#15](https://github.com/Merkleye/dnstwist/issues/15)) ([26f25cf](https://github.com/Merkleye/dnstwist/commit/26f25cf54e80a2daaec99a2850c74dfdac15f1de))
* **release:** declare the conventionalcommits preset ([#17](https://github.com/Merkleye/dnstwist/issues/17)) ([ee03daf](https://github.com/Merkleye/dnstwist/commit/ee03daf21739842e6150ca5f070e2547e01692db))
* **release:** make release-image.sh executable ([#19](https://github.com/Merkleye/dnstwist/issues/19)) ([adfdb25](https://github.com/Merkleye/dnstwist/commit/adfdb25c798224091e1286706bdd8b74f04a04f6))
* **release:** pin the preset to the major its writer can render ([#18](https://github.com/Merkleye/dnstwist/issues/18)) ([6cf5eb5](https://github.com/Merkleye/dnstwist/commit/6cf5eb546e18b1876add395fa6aa5b9297344753)), closes [#17](https://github.com/Merkleye/dnstwist/issues/17)



## Container Image

- `docker pull ghcr.io/merkleye/dnstwist:v1.0.0` — this exact release
- `docker pull ghcr.io/merkleye/dnstwist:v1` — newest 1.x
- `docker pull ghcr.io/merkleye/dnstwist:latest` — newest release

[Package page](https://github.com/merkleye/dnstwist/pkgs/container/dnstwist)
