# リリース手順

Homebrew 配布はソースビルド方式である。Formula は GitHub Releases に添付したソース tarball を落とし、利用者の機械で `cargo install --locked` する。GitHub が自動生成する `/archive/refs/tags/*.tar.gz` は圧縮設定が変わると sha256 が変わるため使わない。

## 版とタグ

- crate の版は `Cargo.toml` の `version` である。
- リリースタグは `v` にその版を続けた形にする。初回は `v0.1.0`。
- タグと `Cargo.toml` の版が一致しない push では、リリースジョブが失敗する。

## タグを切る前に

1. 対象コミットが `main` にあること。
2. そのコミットで GitHub の CI（fmt / clippy / test）が緑であること。赤いままタグを切らない。
3. リリース workflow 自身も、タグ push 後に fmt / clippy / test を再実行する。どれかが落ちれば Release は作られない。

確認例:

```sh
git fetch origin main
git checkout main
git pull --ff-only origin main
gh run list --branch main --limit 5
```

CI が緑であることを見てからタグを切る。

```sh
git tag v0.1.0
git push origin v0.1.0
```

タグは人間が切る。エージェントが初回タグを勝手に push しない。

## リリースジョブがやること

`.github/workflows/release.yml` は `v*` タグの push でのみ動く。

1. タグ名が `v` + `Cargo.toml` の version と一致するか見る。
2. fmt / clippy / test を再実行する。
3. `git archive` で `kekkai-<version>-src.tar.gz` を作る。
4. その tarball の sha256 ファイルを作る。
5. GitHub Release を draft で作り、tarball と sha256 を添付してから公開する。

Release 資産の URL は次の形になる。

```
https://github.com/sotanengel/kekkai/releases/download/v0.1.0/kekkai-0.1.0-src.tar.gz
```

Formula の `url` と `sha256` はこの資産に合わせる。

## tap の Formula 更新

tap リポジトリは `sotanengel/homebrew-kekkai` である。このリポジトリの作成は人間が行う。エージェントは外部リポジトリを作らない。

Formula のドラフトは kekkai 側の `packaging/homebrew/Formula/kekkai.rb` にある。tap を作ったあと、人間がそこへ移す。

リリースのたびに `url` と `sha256` を手で書き換える運用は続けない。tap 作成後は、tap 側に定期ジョブを置く。

- tap 側ジョブが kekkai の最新 Release を読む（公開資産なので読み取りに追加トークンは不要）。
- tarball を落として sha256 を計算する。
- Formula の `url` と `sha256` を更新する PR を tap 自身に出す。
- 書き込みは tap リポジトリの `GITHUB_TOKEN` で行う。kekkai 側に tap 書き込み用の PAT は置かない。
- 秘密情報は人間が用意する。エージェントはトークンを作らない、置かない。

tap がまだ無いあいだは、Release の sha256 を見て Formula ドラフトを手で更新する。

## やってはいけないこと

- CI が赤のままタグを切ること。
- GitHub 自動生成の source archive URL を Formula に書くこと。
- チェックサムを省くこと。
- tap 用トークンを kekkai リポジトリや workflow に書くこと。
