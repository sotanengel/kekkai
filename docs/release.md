# リリース手順

Homebrew 配布はソースビルド方式である。Formula は GitHub Releases に添付したソース tarball を落とし、利用者の機械で `cargo install --locked` する。GitHub が自動生成する `/archive/refs/tags/*.tar.gz` は圧縮設定が変わると sha256 が変わるため使わない。

Formula はこのリポジトリ直下の `Formula/kekkai.rb` にある。別の tap リポジトリは作らない。利用者は URL を明示してこのリポジトリを tap する。

```sh
brew tap sotanengel/kekkai https://github.com/sotanengel/kekkai
brew install sotanengel/kekkai/kekkai
```

タグ `v0.1.0` の push、Release 資産（ソース tarball と sha256）、Formula の url/sha256 実値が揃うまで、README の Install 節は「準備中」と書く。3点が揃う前に、今すぐ入る書き方にしない。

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

CI が緑であることを見てからタグを切る。タグは注釈付きで打つ。

```sh
git tag -a v0.1.0 -m "kekkai 0.1.0"
git push origin v0.1.0
```

タグpushはオーナーの承認を得てから行う。承認なしにタグを切らない。承認済みのリリース実行書がある場合は、エージェントがタグpushまで実行してよい。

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

## Formula の更新（手動）

リリースの頻度が低いあいだ、Formula の `url` と `sha256` は手で更新する。タグ push のジョブから本体へ書き込む自動化はしない。書き込み用トークンも置かない。

Release が公開されたあと、次の順で進める。

1. Release 資産を落とし、公開された sha256 ファイルと突き合わせる。
2. 計算した digest を `Formula/kekkai.rb` の `sha256` に書く。`url` がその版の tarball を指すことも確認する。
3. README の「準備中」表記を外す。この変更は Formula 更新と同じコミットでよい。

照合例（macOS）:

```sh
gh release download v0.1.0 --pattern 'kekkai-0.1.0-src.tar.gz*'
shasum -a 256 kekkai-0.1.0-src.tar.gz
cat kekkai-0.1.0-src.tar.gz.sha256
```

Linux では `shasum -a 256` の代わりに `sha256sum` を使う。`shasum` / `sha256sum` の出力、公開された `.sha256` ファイル、Formula の `sha256` 行が一致しないままコミットしない。

チェックサムが違うと Homebrew のインストールは止まる。この性質は維持する。チェックサムは省かない。

## やってはいけないこと

- CI が赤のままタグを切ること。
- GitHub 自動生成の source archive URL を Formula に書くこと。
- チェックサムを省くこと。
- 別の tap リポジトリを作ること。
- Formula 更新用のトークンをこのリポジトリや workflow に書くこと。

## 利用者向けの `cargo install --git`

README にもこの文書にも、利用者向けの `cargo install --git` は併記しない。

配布経路は、このリポジトリの Homebrew Formula 一つに絞る。Formula はタグ付きソース tarball の URL と sha256 で版を固定する。`cargo install --git` は、その時点の `main` を入れるため版が固定されず、公開したチェックサムとも照合できない。Rust 環境が手元にある利用者向けでも、準備中のあいだに「今すぐ入る」経路として案内しない。

Formula が利用者の機械で実行する `cargo install --locked` は、Homebrew のソースビルド手順である。利用者向けの別配布経路ではない。
