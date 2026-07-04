# Metasploit Framework RAG

LLMを利用したセキュリティ学習アプリの前段として、Metasploit Framework module、CVE、NVD情報を収集し、RAG検索用の知識ベースを作るMVPです。

この実装は教育目的のメタ情報収集と検索に限定しています。Metasploit moduleの実行、実在ホストへのPoC実行、reverse shell生成、RHOST/LHOSTを受け取る攻撃手順生成、evasion/persistence/credential stealing支援は実装していません。

## セットアップ

```bash
cp .env.example .env
docker compose up --build
```

APIは `http://localhost:8000` で起動します。DB migration は compose の api service 起動時に `alembic upgrade head` で実行されます。

手動で migration する場合:

```bash
alembic upgrade head
```

## 主な環境変数

- `DATABASE_URL`: PostgreSQL接続先
- `ENABLE_STARTUP_SYNC`: `true` の場合、API起動時にMetasploit同期をバックグラウンド開始
- `METASPLOIT_REPO_URL`: Metasploit Framework repository URL
- `METASPLOIT_BRANCH`: `master` または `main`
- `METASPLOIT_LOCAL_PATH`: clone/fetch先
- `NVD_API_KEY`: 任意。未設定でも動きますが、NVDのpublic rate limitに合わせて待機を長くします
- `NVD_REQUEST_INTERVAL_SECONDS`: NVD API呼び出し間隔
- `EMBEDDING_PROVIDER`: `dummy` または `openai`
- `EMBEDDING_MODEL`: 例 `text-embedding-3-small`
- `EMBEDDING_DIMENSIONS`: pgvectorの次元数。migration実行時の値と合わせてください

NVD APIは `cveIds`、`lastModStartDate`、`lastModEndDate` を使います。API keyは `apiKey` ヘッダで送信します。

## Metasploit初回同期

```bash
curl -X POST http://localhost:8000/sync/metasploit
```

初回は `modules/exploits/**/*.rb` と `modules/auxiliary/**/*.rb` を全件処理します。2回目以降は保存済みSHAとの差分だけを取り込みます。

同期状態:

```bash
curl http://localhost:8000/sync/status
```

## CVE手動同期

```bash
curl -X POST http://localhost:8000/sync/cve \
  -H 'Content-Type: application/json' \
  -d '{"cve_ids":["CVE-2021-41773"]}'
```

## 検索API

module検索:

```bash
curl 'http://localhost:8000/modules?cve_id=CVE-2021-41773&module_type=exploit&limit=20'
```

CVE詳細:

```bash
curl http://localhost:8000/cves/CVE-2021-41773
```

RAG検索:

```bash
curl -X POST http://localhost:8000/rag/search \
  -H 'Content-Type: application/json' \
  -d '{
    "query": "CVE-2021-41773 の攻撃条件を知りたい",
    "top_k": 8,
    "source_types": ["metasploit_module", "cve"],
    "filters": {"cve_id": "CVE-2021-41773"}
  }'
```

Docker学習環境生成Agent向けコンテキスト:

```bash
curl -X POST http://localhost:8000/rag/build-context \
  -H 'Content-Type: application/json' \
  -d '{
    "input": "CVE-2021-41773 について学習用Docker環境を作りたい",
    "cve_id": "CVE-2021-41773",
    "max_chunks": 10
  }'
```

## 安全制約

- Metasploit moduleは静的に読み取り、実行しません
- 実在ホスト、外部IP、任意のRHOST/LHOSTを対象にする処理はありません
- PoCや攻撃コードを外部ターゲットに対して実行可能な形で出力しません
- build-contextはDocker内部の閉じた学習環境生成に渡す抽象化コンテキストだけを返します

## テスト

```bash
pytest
```

テストでは `DummyEmbeddingProvider` とSQLiteを使い、PostgreSQL/NVD/OpenAIなしでParser、chunking、RAG検索APIを検証します。

## 今後の拡張

- pgvectorの近傍検索index追加
- Ollama / bge-m3 / sentence-transformers provider追加
- Metasploit parserのRuby AST対応
- NVD modified CVEの定期差分同期
- Dockerラボ生成Agentへの安全なhandoff schema拡張
