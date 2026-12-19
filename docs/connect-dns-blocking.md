# CONNECT側DNS遮断の比較

採用は (a) Unbound である。実装の細部は生成コードが正で、この文書と食い違う場合は生成コードを優先する。

現状のCONNECTクラスタは `LOGICAL_DNS` で、宣言されたホスト名をそのまま解決する。`:authority` が `host:443` に一致すれば許可し、解決済みIPは見ない。注入側は upstream RBAC が、接続に選ばれたアドレスを特殊用途範囲なら接続前に拒否する。CONNECT終端後の転送は生TCPなので、そのHTTPフィルタは走らない。

遮断範囲は注入側の生成リストに揃える。IPv4は `0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`255.255.255.255/32`。IPv6は `::/128`、`::1/128`、`fc00::/7`、`fe80::/10`、`ff00::/8`。これに `::ffff:0:0/96`（IPv4射影アドレスでの回避）を足す。private IPを宣言で許可する項目は作らない。

## 共通の前提

生成物は今、`envoyproxy/envoy:v1.40.2` を `cap_drop: ALL`、非root、`read_only`、`no-new-privileges` で起動する。CONNECTクラスタは `dns_lookup_family: V4_ONLY` である。V4_ONLYはIPv6の特殊用途アドレスを今は使わないが、IPv4のprivate解決は止めない。許可漏れの応答はHTTP 403で、本文は `kekkai: host not in egress allow list` である。

Envoy 1.40.2のリリースノートに、Happy Eyeballsの追加アドレスへRBACを適用する修正は無い。該当の不具合は [envoy#48779](https://github.com/envoyproxy/envoy/issues/48779) で、2026-12-03にstaleとして閉じられている。修正候補の [PR #49601](https://github.com/envoyproxy/envoy/pull/49601) は upstream RBAC（HTTPフィルタ）がホストの全アドレスを見る、という変更であり、CONNECT終端後の生TCPには乗らない。

upstream RBACはHTTPフィルタであり、拒否時は接続前に403を返す。公式は、このフィルタをクラスタの upstream HTTP filter として置くこと、下流のHTTPチェインに置いても効かないことを明記している。

- <https://www.envoyproxy.io/docs/envoy/v1.40.2/version_history/v1.40/v1.40.2>
- <https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/upstream_rbac_filter>
- <https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/config/cluster/v3/cluster.proto>（CONNECT終端は生TCPプール）
- <https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/http/upgrades>

論理DNSは、新しい接続を開くとき応答の先頭アドレスを使う。解決が0件でも既存接続は捨てない。名前解決は転送経路では同期に走らない。

- <https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/service_discovery>

ルータが健全な上流を持てないときの詳細は `no_healthy_upstream` で、1.40系の記述では応答は503である。許可漏れの403とは別である。上流が単にダウンしている場合の503とは区別できない。

- <https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_conn_man/response_code_details>
- <https://www.envoyproxy.io/docs/envoy/v1.40.2/version_history/v1.40/v1.40.0>

## (a) フィルタするリゾルバを通し、その応答のアドレスへだけ接続する

Unboundの `private-address` は、公開名の応答から指定プレフィックスに合うA / AAAA / SVCB / HTTPS（ipv4hint、ipv6hintを含む）を取り除く。DNS再バインド対策として文書化されている。既定ではどのプレフィックスも有効にならない。`private-domain` を書くと、その名前は例外になり穴が戻る。公式のDockerイメージは無い。

- <https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html>
- <https://nlnetlabs.nl/documentation/unbound/unbound.conf/>
- <https://community.nlnetlabs.nl/t/docker-image-question/3485>

仕組み:

1. 生成物にUnboundコンテナを足す。待受は5353（1024未満を避け、`CAP_NET_BIND_SERVICE` を要らないようにする）。ホストへポート公開しない。
2. `private-address` に上の全プレフィックスを書く。`private-domain` は空のまま。
3. ルート再帰ではなく、上流リゾルバへ転送する。本番の上流は環境のリゾルバ、試験では既存のDNSモック。
4. CONNECTクラスタと注入クラスタの両方に、c-aresリゾルバを明示する。`resolvers` はUnboundだけを指す。`use_resolvers_as_fallback` は既定のfalseのままにする。falseのとき、列挙したリゾルバがシステムの `/etc/resolv.conf` を置き換える。trueにすると、システムリゾルバが使えるあいだはUnboundを使わず、フィルタが外れる。
5. `getaddrinfo` リゾルバは使わない。システム解決に戻る。
6. agent と egress-proxy には Compose の `dns` を付けない。agent が名前で辿るのは `egress-proxy` だけで、これは Docker の組み込み DNS が答える。Unbound の `access-control` は egress-proxy の固定 IP /32 だけを許可する。agent からの任意名は REFUSED になり、上流へ転送しない。

- <https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/network/dns_resolver/cares/v3/cares_dns_resolver.proto>
- <https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/dns_resolution>
- <https://compose-spec.github.io/compose-spec/container_spec.html>

rebinding / TOCTOU:

検査用に別の解決をして、接続時に別のリゾルバへ聞き直す形にはしない。Envoyが接続に使うアドレスリストは、Unboundがプレフィックスを除いたあとの応答である。2回目の解決がprivateを返しても、Unboundがそれを除いてからEnvoyに渡す。接続先はそのリストの中だけになる。

論理DNSは、後の解決が0件でも前の接続を捨てない。publicのあとにprivateだけが返ると、応答は空になり、既存の接続は前のpublicのまま残る。privateへ切り替わらない。先頭からprivateだけのときは、使うアドレスが無く、503 `no_healthy_upstream` になる。

キャッシュに載るのは除去後の応答である。privateアドレスは応答に残らないのでキャッシュされない。再バインドの試験ではUnboundの `cache-max-ttl` とc-aresの `qcache_max_ttl` を0にし、2回目の応答がキャッシュではなくフィルタを通ることを見る。本番では上流TTLを尊重してよい。キャッシュが効いているあいだ接続先は前のpublicであり、privateではない。

署名付き応答からアドレスを除くと、検証器がbogusにすることがある。その場合も失敗側に倒れる。署名の無い試験ゾーンをpublicの成功経路で通すには、そのゾーンをinsecureとして扱う必要がある。実装時に、publicが通りprivateが除かれる設定を同じ `unbound.conf` で固定する。

Happy Eyeballs:

#48779は、同じ解決結果の追加アドレスへ接続するときupstream RBACが再評価されない、というHTTP側の不具合である。この案は追加アドレスをRBACで拒むのではなく、privateアドレスを応答から除くので、追加アドレスにもprivateが残らない。除き漏れが無い限り、CONNECTでも注入でも、この範囲については追加アドレス経由のprivate接続は起きない。#48779自体は1.40.2に残る。特殊用途以外のCIDR拒否をHappy Eyeballsがすり抜ける問題は、この案の対象外である。

遮断範囲:

注入側と同じプレフィックスに揃える。Unboundの例示（`fd00::/8`）より広く、注入側に合わせて `fc00::/7` を使う。`127.0.0.0/8` を含める。公式は、これを有効にするとスパムブロックリスト（127を返す名前）が使えなくなると書いている。kekkaiの許可対象はAPIホストであり、ブロックリストではない。

運用負荷:

常駐コンテナが1つ増える。特権は足さない。`cap_drop: ALL`、非root、ホストポート非公開を維持できる。公式イメージが無いので、コミュニティイメージは使わない。実装時に、配布元のパッケージを版固定したローカルDockerfileを生成し、実在する版を報告する。agentとproxyの解決先がUnboundダウンのときは解決失敗で、許可ホストへは繋がらない（失敗側）。

ベンダー中立性:

Linuxのnetfilterにも、特定クラウドにも寄らない。コンテナとDNSとEnvoyのクラスタ設定だけで、今のCompose生成物に収まる。Unbound以外のランタイムへ生成先を増やすときは、同じ `private-address` 相当の除去をそのランタイムでやり直す必要がある。

失敗時の挙動:

- 許可ホスト名がprivateにしか解決されない、Unboundが落ちている、解決がタイムアウトする: トンネル確立前のHTTP応答は503 `no_healthy_upstream`（解決タイムアウトはc-aresの `query_timeout_seconds`。未設定時のEnvoy既定は5秒）。本文が `kekkai: host not in egress allow list` の403ではない。
- 上流が単に応答しない場合も503なので、DNS遮断と上流障害は応答コードだけでは区別できない。区別は、private側のモックに接続が届いていないことと、Envoyの `update_failure` で行う。

規模:

生成側は、Unbound設定、Composeサービス、全論理DNSクラスタへのc-ares設定で、おおよそ300行から500行。新規crateは不要。テスト側は、既存の `connect_private_resolution_reaches_upstream_and_is_disclosed` を遮断の検証へ書き換え、publicのあとprivateを返す再バインド、publicのまま200、注入側の既存2本の回帰、をdocker実機で見る。静的検査は生成物にリゾルバと `private-address` があること。設計書§9とEnvoyコメントの書き換えは、その実機が通ってから。

## (b) proxyのnetnsでnftablesがprivate宛を拒否する

仕組み:

egress-proxyコンテナのネットワーク名前空間のoutputフックで、上のプレフィックス宛のパケットを拒否する。接続時に名前を聞き直す処理は無い。TCPが実際に向かう宛先IPが規則に触れる。規則は許可ホストの一覧ではなく固定の特殊用途範囲なので、宣言が変わっても更新しない。起動時に一度入れ、入れられなかったらproxyを起動しない。

nftablesの `reject` はICMPまたはTCP RSTを返す。`inet` ファミリならIPv4とIPv6を一つのテーブルに書ける。`icmpx type admin-prohibited` はv4/v6の両方に対応する理由がある。

- <https://wiki.nftables.org/wiki-nftables/index.php/Rejecting_traffic>
- <https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/service_discovery>

rebinding / TOCTOU:

検査と接続で解決結果がずれても、private宛のパケットは出力時に落ちる。聞き直しの窓は残らない。

Happy Eyeballs:

追加アドレスが特殊用途なら、その接続のパケットも同じoutput規則に掛かる。#48779がRBACを省略しても、パケットフィルタは省略されない。注入側の追加アドレスも、proxyの同じnetnsから出るなら同じく落ちる。

遮断範囲:

注入側と同じ範囲を、IPv4とIPv6の両方に書く。`inet` を使い、片方だけのiptablesで終わらせない。

運用負荷:

`CAP_NET_ADMIN` が要る。このcapabilityはファイアウォール、経路、プロミスキャスを含む。今の生成物は `cap_drop: ALL` かつuid 65532である。規則を入れるには、このサンドボックスを緩めてrootかcapabilityを残す必要がある。`envoyproxy/envoy:v1.40.2` はdistroless系でnftもiptablesも入っていない。バイナリを含む別イメージか、netnsを共有する初期化コンテナが要る。

Docker 29のnftablesバックエンドは実験的で、Dockerがホスト側のテーブルを所有する。規則はそこに足さない。コンテナ自身のnetnsに置く。失敗して開いたままにしないため、規則投入の失敗はプロセス終了にする。

- <https://man7.org/linux/man-pages/man7/capabilities.7.html>
- <https://docs.docker.com/engine/network/firewall-nftables/>
- <https://compose-spec.github.io/compose-spec/container_spec.html>

ベンダー中立性:

Linuxのnetfilterに縛られる。Compose仕様のcapabilityはプラットフォーム依存で、実装は未対応の属性を警告して無視できる。無視されるとフィルタが無い。Windowsコンテナやnetfilterの無いランタイムでは、この保証は存在しない。

失敗時の挙動:

`reject` は接続拒否かICMP到達不能になる。Envoyから見ると上流接続失敗で、許可漏れの403ではない。タイムアウト（`drop` を選んだ場合）は接続失敗そのものに見える。403の本文とは区別できる。上流がダウンしている場合とは区別できない。

規模:

生成側は規則ファイル、capability、nft入りの起動処理、失敗時の終了で、おおよそ200行から400行。テストは(a)と同じ実機シナリオに加え、規則が入れられないときproxyが上がらないことを見る。新規crateは不要。イメージの中身は公式Envoyタグだけでは足りない。

## (c) Envoyの将来機能まで未対応申告を維持する

仕組み:

コードは変えない。解決もパケットも検査しない。申告を残す。

公式に確認した範囲では、待つ相手が無い。

- upstream RBACはHTTPフィルタで、CONNECT終端後の生TCPでは走らない。
- ネットワークRBACは下流接続の属性を見て、論理DNSが選んだ上流IPを見る機能としては書かれていない。TCP proxyと組み合わせる `upstream_connect_mode` は接続の開始を遅らせるだけで、解決済みIPの範囲拒否にはならない。
- #48779の修正候補はHTTPの `onHostSelected` で全アドレスを評価する話で、1.40.2には入っていない。入っても生TCPのCONNECTは対象外である。

- <https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/listeners/network_filters/rbac_filter>
- <https://github.com/envoyproxy/envoy/issues/48779>
- <https://github.com/envoyproxy/envoy/pull/49601>

rebinding / TOCTOU:

塞がない。許可名がprivateに解決されれば接続する。既存のdocker実機テストがこれを固定している。

Happy Eyeballs:

塞がない。注入側の追加アドレスについても、1.40.2の申告を維持する。

遮断範囲:

ランタイムの遮断は増えない。

運用負荷:

生成物の前提は変わらない。特権も追加コンテナも無い。

ベンダー中立性:

変わるものはない。

失敗時の挙動:

遮断が無いので、private解決は上流の応答そのものになる。許可漏れだけが403のまま。

申告を強めるなら、planの警告を一つ足す。条件は「CONNECT許可がホスト名である」。本文は設計書§9と同じ未対応（解決済みIPを見ない、特殊用途へ繋がり得る、#48779）を指す。警告は既定を変えない。エラーにはしない。既存の宣言がplan失敗になると、安全側既定の合意（未宣言は警告、既存はplanが通る）に反する。警告は穴を閉じない。閉じたように書かない。

規模:

警告だけなら生成とplanのテストでおおよそ100行未満。実機テストは現状の「届く」のまま維持する。

## (d) 許可対象をIP、またはホスト名に期待範囲を添えた宣言にする

仕組み:

クラスタを `STATIC` にし、接続先を宣言されたIPだけにする。名前解決を接続経路から外す。ホスト名と期待CIDRの組にする場合も、実行時に名前を解決してから範囲と比較する実装にはしない。その比較は検査と接続で解決が分かれ、TOCTOUが残る。plan時の解決を実行時遮断の代わりにすることは、設計書§9が既に否定している。

範囲に合うIPだけをSTATICエンドポイントとして書く。宣言されたIPが特殊用途ならplanエラーのままにする。許可の逃げ道は作らない。

- <https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/upstream/service_discovery>（Static）

rebinding / TOCTOU:

接続先が宣言IPそのものなので、DNSが後からprivateを返しても接続先は変わらない。名前を残して実行時に解決する形は採らない。

Happy Eyeballs:

試行されるアドレスは宣言されたSTATICのアドレスだけである。特殊用途をplanで拒めば、追加アドレスがprivateになる経路は無い。

遮断範囲:

実行時の範囲拒否ではなく、宣言に書けるアドレスの制限になる。注入側と同じ特殊用途範囲を、宣言の受理時に拒む。実行中にDNSが返すアドレスは見ない（見ない代わりに、そのアドレスへは接続しない）。

運用負荷:

特権も追加プロセスも無い。宣言の書き手がIPを保守する。CDNやAnycastのAPIはアドレスが変わる。変わったあとの接続は、宣言を直すまで失敗する。提供者の公開範囲を広く書くと、その範囲全体が許可になる。既存の `host` はホスト名で、IPリテラルはplanのE016で既に拒んでいる。IP必須へ変えると既存宣言はplanエラーになる。移行期間にホスト名を残すと、残した名前は今の穴のままである。

ベンダー中立性:

EnvoyのSTATICクラスタだけで、特定のOS機能には寄らない。

失敗時の挙動:

宣言に無い宛先は今どおり403である。宣言IPが上流で待ち受けていないときは上流接続失敗で、403ではない。DNS遮断という事象は起きない。

規模:

スキーマ、デコード、plan、EnvoyのSTATIC化、既存フィクスチャの移行、設計書の改訂で、生成と検査を合わせておおよそ800行以上。人間確認が要るスキーマ変更である。今回の確認では、この変更は選ばれていない。

## 推奨

推奨は(a)である。

接続に使うアドレスリストを、特殊用途プレフィックスを除いたDNS応答そのものにする。別解決してから聞き直さない。追加アドレスも同じ応答から出るので、#48779がCONNECTの生TCPでRBACを省略しても、privateな追加アドレスはリストに無い。特権を足さず、今の `cap_drop: ALL` を維持できる。遮断範囲は注入側と揃えられる。失敗は403ではなく503であり、許可漏れと取り違えない。

捨てる理由:

- (b)はパケットそのものを見るので、解決実装の不具合に対しては(a)より広い。採らない。`CAP_NET_ADMIN` はファイアウォール操作を含み、今の非root・全capability破棄と両立しない。netfilterはLinux専用で、Composeは未対応属性を無視できる。無視された場合は穴が開いたまま起動し得る。公式Envoyイメージにnftが無い。
- (c)は穴を開いたままにする。待っているHTTPフィルタはCONNECTの生TCPに乗らない。警告への格上げは、実装までのあいだに足すなら可だが、遮断の代わりにはしない。
- (d)はCDNのアドレス変更を宣言者に寄せ、既存のホスト名宣言を壊す。実行時の名前解決を残すとTOCTOUが残るので、実質STATICへの移行になる。スキーマ変更の確認は取っていない。

どの案でも残るもの:

- 許可した名前が、特殊用途ではない攻撃者の公開IPに解決される接続。これは許可リストの動作である。
- agentが名前を解かず、リテラルのprivate IPへproxyを経由せず直接TCPする場合。agentの `dns` は名前解決だけを覆う。コンテナネットワークの分離は別の保証である。
- 注入側の#48779のうち、特殊用途以外のアドレスを追加試行する問題。(a)は特殊用途アドレスを応答から除くことしかしない。
- (a)の503は、上流障害の503と応答だけでは区別できない。

人間の確認を待つ事項:

1. (a)で実装してよいか。別案を選ぶ場合は、その案だけを実装する。
2. (a)を選ぶ場合、Unboundのパッケージ版とベースイメージの固定は実装時に実在を確認して報告する。コミュニティイメージは使わない。
3. 実装までのあいだplan警告を足すか。足しても穴は閉じたことにしない。
