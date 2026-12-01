"""Well-known package names used for look-alike (typosquat) detection. Stdlib only."""

NPM = frozenset("""
react react-dom vue angular svelte next nuxt express koa fastify hono axios lodash underscore
moment dayjs date-fns chalk commander yargs debug dotenv uuid nanoid classnames prop-types
redux react-redux zustand mobx rxjs typescript ts-node tslib webpack vite rollup esbuild parcel
babel-core @babel/core eslint prettier jest mocha chai vitest cypress playwright puppeteer
jquery bootstrap tailwindcss postcss autoprefixer sass less socket.io ws body-parser cors
helmet morgan cookie-parser jsonwebtoken bcrypt bcryptjs passport mongoose sequelize prisma
typeorm knex pg mysql mysql2 sqlite3 redis ioredis graphql apollo-server node-fetch cross-env
nodemon concurrently rimraf glob minimist semver async bluebird request colors inquirer ora
zod yup joi openai @anthropic-ai/sdk langchain @langchain/core ai @modelcontextprotocol/sdk
sharp multer formidable nodemailer stripe aws-sdk firebase electron
""".split())

PYPI = frozenset("""
requests urllib3 httpx aiohttp flask django fastapi starlette uvicorn gunicorn pydantic numpy
pandas scipy matplotlib seaborn scikit-learn tensorflow torch keras pillow opencv-python
sqlalchemy psycopg2 psycopg2-binary pymysql redis celery boto3 botocore pyyaml jinja2 click
typer rich tqdm pytest setuptools wheel pip six python-dateutil pytz certifi idna
charset-normalizer cryptography pyjwt bcrypt paramiko beautifulsoup4 lxml selenium scrapy
openai anthropic langchain langchain-core langchain-community llama-index transformers
tokenizers datasets huggingface-hub sentence-transformers tiktoken mcp chromadb
pinecone-client faiss-cpu crewai pyautogen streamlit gradio python-dotenv attrs marshmallow
docker kubernetes black flake8 mypy ruff isort poetry virtualenv tornado websockets
""".split())

POPULAR = {"npm": NPM, "PyPI": PYPI}


def _distance(a: str, b: str, limit: int = 2) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance, capped at limit+1."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def _normalize(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def lookalike_of(name: str, ecosystem: str) -> str | None:
    """Return the popular package this name closely imitates, if any."""
    popular = POPULAR.get(ecosystem)
    if not popular or len(name) < 4:
        return None
    norm = _normalize(name)
    normalized_popular = {_normalize(p): p for p in popular}
    if norm in normalized_popular:
        return None
    for cand_norm, cand in normalized_popular.items():
        if len(cand_norm) < 4:
            continue
        limit = 1 if len(cand_norm) < 9 else 2
        if _distance(norm, cand_norm, limit) <= limit:
            return cand
    return None
