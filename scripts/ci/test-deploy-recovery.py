#!/usr/bin/env python3
"""Run actual workflow Bash against offline CLI/HTTP boundaries only."""
import hashlib
import json
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / ".github/workflows/docker.yml").read_text()
# The deploy step reads the workflow-level pin, which the step-only harness must supply itself.
PHALA_OS_IMAGE = re.search(r"^  PHALA_OS_IMAGE: (\S+)$", SOURCE, re.MULTILINE)[1]
PHALA_OS_IMAGE_HASH = re.search(r"^  PHALA_OS_IMAGE_HASH: (\S+)$", SOURCE, re.MULTILINE)[1]
PHALA_OS_SWITCH_FROM = re.search(r"^  PHALA_OS_SWITCH_FROM: (\S+)$", SOURCE, re.MULTILINE)[1]
PHALA_OS_SWITCH_FROM_HASH = re.search(r"^  PHALA_OS_SWITCH_FROM_HASH: (\S+)$", SOURCE, re.MULTILINE)[1]
PHALA_PRELAUNCH_SHA256 = re.search(r"^  PHALA_PRELAUNCH_SHA256: (\S+)$", SOURCE, re.MULTILINE)[1]
# The deploy-phala job-level setting the deploy step's extra node wait reads.
NODE_READY_EXTRA_WAIT_SECONDS = re.search(r'^      NODE_READY_EXTRA_WAIT_SECONDS: "(\d+)"$', SOURCE, re.MULTILINE)[1]
# What phala 1.1.19 prints when its 300 s ready wait in `phala deploy --wait` ends first.
PHALA_READY_TIMEOUT = "Wait failed: Timeout waiting for CVM to be ready (300s)"
DIGEST = "sha256:4bdae4fc232d886bb56bfbce4ec62ed4b8fb4e1369a01f6afb73d06dd68c188f"
REVISION = "e18578ff9162986ddd813259c60f73866e3e60d1"
# The real PROD_TINYCLOUD_QUOTA_URL shape: billing's bare HTTPS origin, not a /api/quota path.
BILLING_URL = "https://billing.example.invalid"
N0 = (ROOT / "scripts/ci/fixtures/tc959-n0-compose.yaml").read_bytes()
PRE_N0 = (ROOT / "ops/rollback/pre-n0-compose.yaml").read_bytes()
STOP_LOGS = (ROOT / "ops/rollback/pre-n0-stop-local-logs.yaml").read_bytes()
CURRENT = (ROOT / "docker-compose.dstack-postgres.yaml").read_bytes()
# Ordinary (pre-N0) template from main before #309: the captured rollback compose with its digest pin
# reverted to the :dstack tag. The workflow accepts these bytes by raw hash.
PRE_N0_TEMPLATE = PRE_N0.replace(b"@" + DIGEST.encode(), b":dstack")
assert hashlib.sha256(PRE_N0_TEMPLATE).hexdigest() == "28302d6761d841b7cc5c11314aed2d377735e6bbdcaf85972a752e03bc9fdc93"
RELEASE_DIGEST = "sha256:" + "b" * 64
RELEASE_REVISION = "c" * 40
RELEASE = {"deploy_image_digest": RELEASE_DIGEST, "image_version": "1.21.0",
           "rollback_image_version": "1.21.0", "rollback_image_revision": RELEASE_REVISION}
RELEASED = {"1.21.0": (RELEASE_REVISION, "1.21.0")}
RELEASE_N0 = N0.replace(DIGEST.encode(), RELEASE_DIGEST.encode())
OLD_REVISION = "a" * 40
ANCIENT_REVISION = "9" * 40
ORDER = [ANCIENT_REVISION, OLD_REVISION, REVISION, RELEASE_REVISION]
CANARIES = []
# Stands for "the same value as TINYCLOUD_ADMIN_SECRET" in run_deploy's stats_token.
ADMIN_VALUE = object()
# What sync.mjs prints when the CVM's allowed_envs names a variable the sealed file lacks.
GUARD_MESSAGE = "::error::allowed_envs synchronization failed during complete whitelist validation; response details withheld."


def shell_for_step(name):
    marker = "      - name: " + name + "\n"
    block = SOURCE.split(marker, 1)[1]
    lines = []
    for line in block.split("        run: |\n", 1)[1].splitlines():
        if line and not line.startswith("          "):
            break
        lines.append(line)
    return textwrap.dedent("\n".join(lines))


def enabled(condition, context):
    literals = []
    def protect(match):
        literals.append(match[0])
        return f"@{len(literals)-1}@"
    condition = re.sub(r"'[^']*'", protect, condition)
    condition = re.sub(r"(?:github|inputs|steps|needs|vars)\.[\w.-]+(?:\.[\w.-]+)*",
                       lambda match: repr(context.get(match[0], "")), condition)
    condition = condition.replace("success()", repr(context.get("job.success", True)))
    condition = condition.replace("always()", "True").replace("cancelled()", "False")
    condition = re.sub(r"!(?!=)", "not ", condition).replace("&&", " and ").replace("||", " or ")
    for index, literal in enumerate(literals):
        condition = condition.replace(f"@{index}@", literal)
    return bool(eval("(" + condition + ")", {"__builtins__": {}}, {}))


def step_enabled(name, context):
    block = SOURCE.split("      - name: " + name + "\n", 1)[1]
    prefix = block.split("        run:", 1)[0]
    if not context["job.success"] and "always()" not in prefix and "!cancelled()" not in prefix:
        return False
    if "        if: >-\n" in prefix:
        condition = prefix.split("        if: >-\n", 1)[1].split("\n        env:", 1)[0].strip()[3:-2]
    elif "        if: " in prefix:
        condition = prefix.split("        if: ", 1)[1].split("\n", 1)[0].strip()
        if condition.startswith("${{"):
            condition = condition[3:-2]
    else:
        return context["job.success"]
    return enabled(condition, context)

def step_id(name):
    block = SOURCE.split("      - name: " + name + "\n", 1)[1].split("\n      - name:", 1)[0]
    found = re.search(r"(?m)^        id: (\w+)$", block)
    return found[1] if found else None

def input_env_for_step(name, inputs):
    block = SOURCE.split("      - name: " + name + "\n", 1)[1].split("\n      - name:", 1)[0]
    if "        env:\n" not in block:
        return {}
    env_block = block.split("        env:\n", 1)[1].split("\n        run:", 1)[0]
    return {
        match[1]: inputs.get(match[2], "")
        for match in re.finditer(r"(?m)^          ([A-Z0-9_]+): \$\{\{ inputs\.([a-z0-9_]+) \}\}$", env_block)
    }




CLI = r'''#!/usr/bin/env python3
import json, os, re, subprocess, sys
from pathlib import Path
args=sys.argv[1:]; name=Path(sys.argv[0]).name
state=Path(os.environ['TEST_STATE'])
def event(value):
    data=json.loads(state.read_text()); data['events'].append(value); state.write_text(json.dumps(data))
if name=='docker':
    if args[0]=='pull': event('image-pull')
    elif args[:2]==['image','inspect']:
        print(os.environ['OCI_REVISION'] if 'revision' in args[-1] else os.environ['OCI_LABEL'])
    elif args[0]=='run':
        assert args[-1]=='--validate-config' and 'none' in args and '--read-only' in args; event('sealed-preflight')
        passed = dict(a.split('=', 1) if '=' in a else (a, os.environ.get(a, '')) for a in (args[i + 1] for i, x in enumerate(args) if x == '-e'))
        event('preflight-named-keys=' + passed.get('TINYCLOUD_ENCRYPTION_NETWORK__NAMED_KEYS_V1', '<absent>') + ' ledger=' + passed.get('TINYCLOUD_ENCRYPTION_NETWORK__DELETION_LEDGER_PATH', '<absent>'))
        # Stands for the node's startup rule: named keys on needs an absolute deletion ledger path.
        if passed.get('TINYCLOUD_ENCRYPTION_NETWORK__NAMED_KEYS_V1') == 'true' and not passed.get('TINYCLOUD_ENCRYPTION_NETWORK__DELETION_LEDGER_PATH', '').startswith('/'):
            print('encryption_network.deletion_ledger_path is required when named_keys_v1 is on', file=sys.stderr); sys.exit(1)
    elif args[0]=='compose':
        assert args[-2:]==['config','--quiet']; assert Path('.phala-prod.env').stat().st_mode & 0o777==0o600
    else: raise SystemExit('Unexpected Docker boundary')
elif name=='git':
    releases=json.loads(os.environ['TEST_RELEASES'])
    if args[0]=='show' and args[1].endswith(':scripts/ci/release-indexes.sql'):
        catalog=json.loads(os.environ['TEST_INDEX_CATALOGS']).get(args[1].split(':',1)[0])
        if catalog is None: sys.exit(128)
        print(catalog, end='')
        sys.exit(0)
    if os.environ.get('TEST_GUARD_FIXTURE') and (args[0] in ('diff','ls-tree') or (args[0]=='show' and not args[1].endswith('Cargo.toml'))):
        # Real git over a real fixture repository: the rollback migration guard reads actual diffs.
        sys.exit(subprocess.run([os.environ['TEST_REAL_GIT'],'-C',os.environ['TEST_GUARD_FIXTURE'],*args]).returncode)
    elif args[0]=='ls-tree':
        # The running revision's lowest rollback version; an empty listing means it has no such file.
        assert args[1:]==[os.environ['RUNNING_REVISION'],'--','ops/rollback/lowest-version.json']
        if os.environ['TEST_LOWEST']: print('100644 blob '+'0'*40+'\tops/rollback/lowest-version.json')
    elif args==['show',os.environ.get('RUNNING_REVISION','')+':ops/rollback/lowest-version.json']: print(os.environ['TEST_LOWEST'])
    elif args==['rev-parse','HEAD']: print('f'*40)
    elif args[:2]==['merge-base','--is-ancestor'] and len(args)==4:
        order=json.loads(os.environ['TEST_ORDER'])
        ok=args[2] in order and args[3] in order and order.index(args[2])<=order.index(args[3])
        sys.exit(0 if ok else 1)
    elif args[:2]==['diff','--quiet'] and args[-2:]==['--','tinycloud-core/src/migrations']:
        sys.exit(1 if os.environ['TEST_MIGRATION_DIFF']=='true' else 0)
    elif args[:3]==['rev-parse','--verify','--quiet'] and len(args)==4:
        tag=args[3]; assert tag.startswith('refs/tags/v') and tag.endswith('^{commit}')
        release=releases.get(tag[len('refs/tags/v'):-len('^{commit}')])
        if release is None: sys.exit(1)
        print(release[0])
    elif args[0]=='show' and len(args)==2:
        revision,path=args[1].split(':',1); assert path=='tinycloud-node-server/Cargo.toml'
        crates=[crate for tagged,crate in releases.values() if tagged==revision]
        if not crates: sys.exit(128)
        print('[package]\nname = "tinycloud-node"\nversion = "'+crates[0]+'"')
    else: raise SystemExit('Unexpected git boundary')
elif name=='psql':
    sql=sys.stdin.read(); dsn=args[args.index('--dbname')+1]
    assert dsn==os.environ['ROLLBACK_DATABASE_URL'] and os.environ['PGOPTIONS']=='-c default_transaction_read_only=on'
    assert sql.startswith('BEGIN TRANSACTION READ ONLY;') and sql.rstrip().endswith('ROLLBACK;')
    assert not re.search(r'\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|COMMIT)\b', sql, re.I), 'psql boundary is read-only'
    event('db-read')
    if os.environ.get('TEST_DB_FAIL')=='true': print('connection to '+dsn+' failed', file=sys.stderr); sys.exit(2)
    db=json.loads(os.environ['TEST_DB'])
    for kind,migration in re.findall(r"SELECT '(precondition|registered)', '([a-z0-9_]+)', count", sql): print(kind+'|'+migration+'|'+str(db.get(kind,{}).get(migration,0)))
elif name=='python3.12':
    assert args==['-m','venv',str(Path(os.environ['RUNNER_TEMP'])/'release-index-check')]
    assert 'INDEX_CHECK_DATABASE_URL' not in os.environ
    event('index-client-venv')
    sys.exit(1 if os.environ['FAIL_AT']=='index-install' else 0)
elif name=='python':
    if args[:2]==['-m','pip']:
        assert args[2:]==['install','--require-hashes','--no-deps','--only-binary=:all:','-r','scripts/ci/release-index-client.txt']
        assert 'INDEX_CHECK_DATABASE_URL' not in os.environ
        event('index-client-install')
        sys.exit(0)
    assert args==['scripts/ci/check-release-indexes.py']
    phase='after' if 'ingress-health' in json.loads(state.read_text())['events'] else 'before'
    event('release-index-check-'+phase)
    dsn=os.environ.get('INDEX_CHECK_DATABASE_URL')
    if not dsn or os.environ['FAIL_AT']=='index-'+phase:
        print('Database error from '+str(dsn),file=sys.stderr)
        sys.exit(1)
    sql=Path('scripts/ci/release-indexes.sql').read_text()
    assert 'target_sql_must_not_run' not in sql
    if "'idx_new_release_only'," in sql:
        print('idx_new_release_only: no')
        sys.exit(1)
elif name=='node':
    names=[line.split('=',1)[0] for line in Path('.phala-prod.env').read_text().splitlines()]
    assert 'BETTERSTACK_SOURCE_TOKEN' in names and 'QUOTA_BILLING_ADMIN_SECRET' not in names
    data=json.loads(state.read_text()); data['values']['env_names']=names; state.write_text(json.dumps(data))
    sealed=dict(row.split('=',1) for row in Path('.phala-prod.env').read_text().splitlines()); event('sealed-named-keys-v1='+sealed.get('NAMED_KEYS_V1','<absent>'))
    data=json.loads(state.read_text()); data['values']['sealed_sql_identity_fence']=sealed.get('SQL_IDENTITY_FENCE','<absent>'); state.write_text(json.dumps(data))
    if args[-1]=='--check':
        event('whitelist-check')
        # What sync.mjs does when the CVM's allowed_envs names a variable the sealed file lacks.
        if any(name not in names for name in os.environ.get('TEST_ALLOWED_ENVS','').split()):
            print(os.environ['TEST_GUARD_MESSAGE'],file=sys.stderr); raise SystemExit(1)
    else:
        event('whitelist-sync')
        if os.environ['FAIL_AT']=='sync': raise SystemExit('Fixed synchronization failure')
        event('final-restart')
elif name=='phala':
    assert args[:3]==['deploy','--cvm-id','tinycloud-node']
    assert '--pre-launch-script' in args and args[args.index('--pre-launch-script')+1]=='scripts/ci/phala-prelaunch.sh'
    assert '--no-public-logs' in args and '--no-public-sysinfo' in args
    event('cvm-deploy')
    if os.environ['FAIL_AT']=='deploy':
        print(os.environ['PHALA_ENV_BETTERSTACK_SOURCE_TOKEN'],file=sys.stderr); sys.exit(1)
    if os.environ['FAIL_AT'] in ('slow-ready','slow-ready-stale'):
        # The update was accepted; only the CLI's ready wait ended first. Its output is never logged.
        print(os.environ['PHALA_ENV_BETTERSTACK_SOURCE_TOKEN']); print(os.environ['TEST_READY_TIMEOUT'],file=sys.stderr); sys.exit(1)
elif name=='curl':
    url=next(value for value in args if value.startswith('https://'))
    if url=='https://node.tinycloud.xyz/healthz':
        assert '--max-time' in args; event('node-healthz')
    elif url.endswith('/version'):
        event('ingress-health' if 'tee.node.' in url else 'version-health')
        print(json.dumps({'version':'not-ready' if os.environ['FAIL_AT'] in ('health','slow-ready-stale') else os.environ['OCI_LABEL'].split('-dstack')[0]}))
    else:
        assert url.startswith('https://tee.node.tinycloud.xyz/policy/v3/')
        if '-o' in args: Path(args[args.index('-o')+1]).write_text('{}')
        event('policy-probe'); print('500' if os.environ['FAIL_AT']=='policy' else ('401' if url.endswith('/deliveries/authorize') else '400'),end='')
elif name=='sleep': pass
else: raise SystemExit('Unexpected CLI boundary')
'''

HTTP = r'''import http.client, io, json, os, random, socket
from pathlib import Path
from urllib.parse import unquote
socket.create_connection=lambda *a,**k: (_ for _ in ()).throw(AssertionError('Real network forbidden'))
class Connection:
    def __init__(self,host,timeout,**kwargs):
        assert host in ('node.tinycloud.xyz','billing.example.invalid'); self.host=host
    def request(self,method,path,body=None,headers=None):
        expected=os.environ['QUOTA_BILLING_ADMIN_SECRET'] if self.host=='billing.example.invalid' else os.environ['QUOTA_ADMIN_SECRET']
        assert headers['Authorization']=='Bearer '+expected
        assert self.host!='billing.example.invalid' or path.startswith('/api/admin/storage-comp/')
        self.method,self.path=method,path
        state=Path(os.environ['TEST_STATE']); data=json.loads(state.read_text())
        if self.host=='billing.example.invalid': data['events'].append('billing-comp')
        elif path=='/admin/usage': data['events'].append('quota-inventory')
        elif method=='PUT': data['events'].append('quota-put'); data['values'][path]=json.loads(body)['limit_bytes']
        elif method=='DELETE': raise AssertionError('Node override deletion is forbidden')
        else: data['events'].append('quota-readback')
        state.write_text(json.dumps(data))
    def getresponse(self):
        data=json.loads(Path(os.environ['TEST_STATE']).read_text())
        rows=json.loads(Path('ops/quota-overrides.json').read_text())
        targets=rows.get('overrides',rows)
        status=200
        if self.host=='billing.example.invalid':
            if rows.get('authority')=='billing':
                account_floor=rows['billing']['account_floor_bytes']; headroom=rows['billing']['headroom_bytes']
                payload={'active':True,'comp_bytes':1,'account_limit_bytes':account_floor+100,'storage_limit_bytes':headroom+100}
            else: status,payload=404,os.environ['QUOTA_BILLING_ADMIN_SECRET']
        elif os.environ['FAIL_AT']=='quota': status,payload=503,os.environ['QUOTA_ADMIN_SECRET']
        elif self.path=='/admin/usage':
            # The node's real, unpaginated inventory: every space, ~107 bytes a row (prod: ~1,034 spaces).
            rng=random.Random(959); spaces=[{'space_id':space,'usage_bytes':10} for space in targets]
            spaces+=[{'space_id':'tinycloud:pkh:eip155:1:0x%040x:default'%rng.getrandbits(160),'usage_bytes':rng.choice([None,rng.randint(1,700000000)])} for _ in range(3000)]
            payload={'spaces':spaces,'count':len(spaces)}
        else:
            value=data['values'].get(self.path)
            payload={'space_id':unquote(self.path.removeprefix('/admin/quota/')),'override_bytes':value,'effective_limit_bytes':value if value is not None else 123}
        stream=io.BytesIO(json.dumps(payload).encode())
        class Response:
            def read(self,count): return stream.read(count)
        response=Response(); response.status=status; return response
    def close(self): pass
http.client.HTTPSConnection=Connection
'''

# Rollback across additive-only migrations (scripts/ci/rollback-migration-guard.py): real git over a
# throwaway repository, a recording psql boundary, and a synthetic allowlist.
GUARD_SCRIPT = ROOT / "scripts/ci/rollback-migration-guard.py"
MIGRATIONS_DIR = "tinycloud-core/src/migrations"
BASE_MIGRATION = "m20260101_000000_base"
KEM_MIGRATION = "m20261204_000000_encryption_network_kem"
OTHER_MIGRATION = "m20261205_000000_something_else"


def migration_source(name):
    return f"// {name}\n"


def registry_source(names):
    # Like the real mod.rs, a migration added after the base one carries a whole-line comment.
    return ("".join(f"pub mod {name};\n" for name in names) + "pub struct Migrator;\nfn migrations() {\n    vec![\n"
            + "".join(f"        Box::new({name}::Migration),\n" if name == BASE_MIGRATION else
                      f"        // reversible, so listed early\n        Box::new({name}::Migration),\n" for name in names)
            + "    ]\n}\n")


def allowlist_json(names):
    return json.dumps({"schema": 1, "migrations": [
        {"name": name, "sha256": hashlib.sha256(migration_source(name).encode()).hexdigest(), "reason": "additive",
         "proof_test": "a_test", "requires_no_rows": {"table": "encryption_network", "column": "sealed_kem_seed"}}
        for name in names]}).encode()


def build_guard_repo(directory, *, added=(KEM_MIGRATION,), listed=None, mutate=None):
    """A target commit holding one migration and a running commit that adds `added`, then `mutate`s.

    Returns (repo, target, running, allowlist bytes listing `listed`, default `added`)."""
    repo = Path(directory) / "repo"
    def git(*args):
        done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                               "-C", str(repo), *args], check=True, capture_output=True, text=True)
        return done.stdout.strip()
    (repo / MIGRATIONS_DIR).mkdir(parents=True)
    (repo / MIGRATIONS_DIR / f"{BASE_MIGRATION}.rs").write_text(migration_source(BASE_MIGRATION))
    (repo / MIGRATIONS_DIR / "mod.rs").write_text(registry_source([BASE_MIGRATION]))
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "target")
    target = git("rev-parse", "HEAD")
    for name in added:
        (repo / MIGRATIONS_DIR / f"{name}.rs").write_text(migration_source(name))
    (repo / MIGRATIONS_DIR / "mod.rs").write_text(registry_source([BASE_MIGRATION, *added]))
    allowlist = allowlist_json(added if listed is None else listed)
    if mutate:
        mutate(repo)
    git("add", "-A")
    git("commit", "-q", "-m", "running")
    return repo, target, git("rev-parse", "HEAD"), allowlist




# The lowest version a running release may go back to (scripts/ci/lowest-rollback-version.py).
LOWEST_SCRIPT = ROOT / "scripts/ci/lowest-rollback-version.py"
INDEX_CATALOG = (ROOT / "scripts/ci/release-indexes.sql").read_text()


def lowest_json(version, **changes):
    return json.dumps({"schema": 1, "lowest_version": version, "reason": "Older releases read other files.", **changes})


class SafeResult(unittest.TextTestResult):
    def _exc_info_to_string(self, error, test):
        text = super()._exc_info_to_string(error, test)
        for value in CANARIES:
            text = text.replace(value, "[withheld]")
        return text


class IndexInventoryTests(unittest.TestCase):
    def test_new_concurrent_index_recipes_cannot_pass_unlisted(self):
        recipes = {
            '//! CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_test_release_drift ON t (id);':
                "missing ['idx_test_release_drift']",
            'format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {} ON t (id)", spec.name);':
                "Cannot inventory concurrent index definition",
            'let concurrent = if online { "CONCURRENTLY " } else { "" };\n'
            'format!("CREATE INDEX {concurrent}IF NOT EXISTS {} ON {} (id)", spec.name, spec.table);':
                "Cannot inventory formatted concurrent index definition",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / MIGRATIONS_DIR).mkdir(parents=True)
            (root / "scripts/ci").mkdir(parents=True)
            checker = root / "scripts/ci/test-release-index-inventory.py"
            shutil.copyfile(ROOT / "scripts/ci" / checker.name, checker)
            (checker.parent / "release-indexes.sql").write_text(INDEX_CATALOG)
            for recipe, error in recipes.items():
                with self.subTest(error=error):
                    (root / MIGRATIONS_DIR / "m20990101_000000_index_drift.rs").write_text(recipe)
                    result = subprocess.run([sys.executable, str(checker)], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(error, result.stderr)


class RecoveryTests(unittest.TestCase):
    def run_deploy(self, compose=CURRENT, changes=None, *, fail_at="", artifact_error="", authority="node-override",
                   missing_billing=False, missing_authorization=False, approved_privacy="", event="workflow_dispatch", stats_token=None,
                   allowed_stats=False, migration_diff=False, guard_fixture=None, lowest="",
                   running_image="",  # test-ruling: TC-3765 scripts/ci/test-deploy-recovery.py additive running_image kwarg + new test only (2026-11-22)
                   ref="refs/heads/main", oci_label=None, oci_revision=None, build_digest="", releases=RELEASED, running=REVISION,
                   order=None, checkout_catalog=INDEX_CATALOG, index_catalogs=None, index_credential=True):
        inputs = {"deploy_phala": "true", "authorize_quota_values": "true", "image_version": "1.20.6",
                  "deploy_image_digest": DIGEST, "rollback_image_version": "1.20.6", "rollback_image_revision": REVISION,
                  "rollback_pre_n0": "false", "rollback_privacy_mode": "unselected", "rollback_release": "false",
                  "rollback_reason": "", "allow_non_descendant": "false", "named_keys_v1": "false",
                  "sql_identity_fence": "false"}
        inputs.update(changes or {})
        if missing_authorization:
            inputs.pop("authorize_quota_values", None)
        canary = secrets.token_urlsafe(32)
        CANARIES.append(canary)
        index_dsn = "postgres://catalog:" + canary + "@index-db.invalid/node" if index_credential else ""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binaries = root / "bin"; binaries.mkdir()
            for name in ("docker", "git", "node", "phala", "curl", "sleep", "psql", "python3.12"):
                binary = binaries / name; binary.write_text(CLI); binary.chmod(0o700)
            (root / "sitecustomize.py").write_text(HTTP)
            (root / "tinycloud-node-server").mkdir()
            (root / "tinycloud-node-server/Cargo.toml").write_text('version = "1.20.7"\n')
            (root / "phala-env-sync").mkdir()
            (root / "scripts/ci").mkdir(parents=True)
            client = root / "release-index-check/bin/python"
            client.parent.mkdir(parents=True)
            client.write_text(CLI)
            client.chmod(0o700)
            for name in ("run-release-index-check.sh", "prepare-deploy-index-check.py", "check-release-indexes.py"):
                shutil.copyfile(ROOT / "scripts/ci" / name, root / "scripts/ci" / name)
            (root / "scripts/ci/release-indexes.sql").write_text(checkout_catalog)
            (root / "scripts/ci/reconcile-quota.py").write_bytes((ROOT / "scripts/ci/reconcile-quota.py").read_bytes())
            (root / "scripts/ci/rollback-migration-guard.py").write_bytes((ROOT / "scripts/ci/rollback-migration-guard.py").read_bytes())
            (root / "scripts/ci/lowest-rollback-version.py").write_bytes(LOWEST_SCRIPT.read_bytes())
            (root / "scripts/ci/wait-node-version.sh").write_bytes((ROOT / "scripts/ci/wait-node-version.sh").read_bytes())
            (root / "ops/rollback").mkdir(parents=True)
            for filename, content in (("pre-n0-compose.yaml", PRE_N0), ("pre-n0-stop-local-logs.yaml", STOP_LOGS),
                                      ("additive-migrations.json", (guard_fixture or {}).get("allowlist", (ROOT / "ops/rollback/additive-migrations.json").read_bytes()))):
                (root / "ops/rollback" / filename).write_bytes(content)
            base_artifact = root / "ops/rollback/pre-n0-compose.yaml"
            if artifact_error == "drift": base_artifact.write_bytes(PRE_N0 + b"\n# drift\n")
            if artifact_error == "missing": base_artifact.unlink()
            if artifact_error == "symlink":
                base_artifact.unlink(); (root / "alternate.yaml").write_bytes(PRE_N0); base_artifact.symlink_to(root / "alternate.yaml")
            if artifact_error == "stop-drift": (root / "ops/rollback/pre-n0-stop-local-logs.yaml").write_bytes(STOP_LOGS + b"\n# drift\n")
            config = json.loads((ROOT / "ops/quota-overrides.json").read_text())
            config["authority"] = authority
            if authority is None: config.pop("authority")
            (root / "ops/quota-overrides.json").write_text(json.dumps(config))
            compose_path = root / "docker-compose.dstack-postgres.yaml"; compose_path.write_bytes(compose)
            if artifact_error == "root-symlink":
                compose_path.unlink(); (root / "destination.yaml").write_bytes(compose); compose_path.symlink_to(root / "destination.yaml")
            state = root / "state"; state.write_text(json.dumps({"events": [], "values": {}}))
            output = root / "output"; summary = root / "summary"
            deploy = shell_for_step("Deploy to Phala Cloud")
            required = deploy.split("required_vars=(\n", 1)[1].split("\n)", 1)[0].split()
            env = {name: canary for name in required}
            env.update({"PHALA_OS_IMAGE": PHALA_OS_IMAGE,
                        "PATH": str(binaries) + ":" + str(Path(sys.executable).parent) + ":/usr/bin:/bin",
                        "PYTHONPATH": directory, "TMPDIR": directory, "RUNNER_TEMP": directory, "TEST_STATE": str(state),
                        "GITHUB_WORKSPACE": directory,
                        "FAIL_AT": fail_at, "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary),
                        "REGISTRY": "ghcr.io", "IMAGE_NAME": "tinycloudlabs/tinycloud-node", "BUILD_DIGEST": build_digest,
                        "EVENT_NAME": event, "GITHUB_REF": ref, "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "main", "RELEASE_TAG": "",
                        "INPUT_DEPLOY_PHALA": inputs["deploy_phala"], "AUTHORIZE_QUOTA_VALUES": inputs.get("authorize_quota_values", "false"),
                        "INPUT_IMAGE_VERSION": inputs["image_version"], "INPUT_DEPLOY_DIGEST": inputs["deploy_image_digest"],
                        "ROLLBACK_VERSION": inputs.get("rollback_image_version", ""), "ROLLBACK_REVISION": inputs.get("rollback_image_revision", ""),
                        "ROLLBACK_PRE_N0": inputs["rollback_pre_n0"], "ROLLBACK_PRIVACY_MODE": inputs["rollback_privacy_mode"],
                        "APPROVED_ROLLBACK_PRIVACY_MODE": approved_privacy, "INCLUDE_TC_BENCH_V1": "false",
                        "DEPLOY_VERSION": inputs["image_version"], "OCI_LABEL": oci_label or inputs["image_version"] + "-dstack",
                        "OCI_REVISION": oci_revision or inputs.get("rollback_image_revision") or "f" * 40,
                        # Production maps both from PROD_TINYCLOUD_ADMIN_SECRET: one shared value.
                        "QUOTA_ADMIN_SECRET": canary, "QUOTA_BILLING_ADMIN_SECRET": canary,
                        # Production maps both from PROD_TINYCLOUD_QUOTA_URL: billing's base URL.
                        "QUOTA_BILLING_URL": BILLING_URL, "PHALA_ENV_TINYCLOUD_QUOTA_URL": BILLING_URL, "TEST_RELEASES": json.dumps(releases),
                        "TEST_GUARD_MESSAGE": GUARD_MESSAGE, "TEST_READY_TIMEOUT": PHALA_READY_TIMEOUT,
                        "NODE_READY_EXTRA_WAIT_SECONDS": NODE_READY_EXTRA_WAIT_SECONDS,
                        "TEST_ORDER": json.dumps(order or ORDER), "TEST_LOWEST": lowest,
                        "TEST_MIGRATION_DIFF": str(migration_diff).lower(), "TEST_DB": json.dumps((guard_fixture or {}).get("db", {})),
                        "TEST_DB_FAIL": str((guard_fixture or {}).get("db_fail", False)).lower(),
                        "ROLLBACK_DATABASE_URL": "postgres://node:" + canary + "@db.invalid/prod",
                        "TEST_REAL_GIT": shutil.which("git"),
                        "TEST_INDEX_CATALOGS": json.dumps(index_catalogs if index_catalogs is not None else {
                            env_revision: INDEX_CATALOG for env_revision in
                            {oci_revision, inputs.get("rollback_image_revision"), "f" * 40} if env_revision
                        })})
            if guard_fixture: env["TEST_GUARD_FIXTURE"] = str(guard_fixture["repo"])
            if running: env["RUNNING_REVISION"] = running
            if running_image: env["RUNNING_IMAGE"] = running_image
            if allowed_stats: env["TEST_ALLOWED_ENVS"] = "NODE_STATS_READ_TOKEN"
            if stats_token == ADMIN_VALUE: stats_token = canary
            if stats_token is not None:
                env["PHALA_ENV_NODE_STATS_READ_TOKEN"] = stats_token
                if stats_token and stats_token != canary: CANARIES.append(stats_token)
            if missing_billing: env.pop("QUOTA_BILLING_ADMIN_SECRET")
            env["PHALA_ENV_NAMED_KEYS_V1"] = inputs.get("named_keys_v1", "false")
            env["TINYCLOUD_ENCRYPTION_NETWORK__NAMED_KEYS_V1"] = inputs.get("named_keys_v1", "false")
            context = {"github.event_name": event, "github.ref": ref, "job.success": True,
                       **{"inputs." + key: (value == "true" if value in ("true", "false") else value) for key, value in inputs.items()}}
            logs = ""
            names = ["Validate image version against Cargo.toml", "Preflight quota authority", "Validate and pin deployment image",
                     "Verify rollback database compatibility",
                     "Preflight sealed runtime configuration", "Prepare allowed_envs synchronization",
                     "Report release index check exemption", "Install release index check client",
                     "Verify release indexes before deploy", "Deploy to Phala Cloud",
                     "Verify deployed version", "Verify deployed ingress health", "Restore storage quota overrides",
                     "Verify deployed Policy/v3 routes", "Report unverified storage overrides", "Verify release indexes after deploy"]
            names.sort(key=lambda name: SOURCE.index("      - name: " + name + "\n"))
            for name in names:
                script = shell_for_step(name)
                selected = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
                context.update({"steps.pin.outputs." + key: value for key, value in selected.items()})
                context["steps.deploy.outputs.cvm_mutation_attempted"] = selected.get("cvm_mutation_attempted", "")
                sid = step_id(name)
                if not step_enabled(name, context):
                    if sid: context[f"steps.{sid}.outcome"] = "skipped"
                    continue
                step_env = {**env, **input_env_for_step(name, inputs),
                            "EXPECTED": selected.get("version", inputs["image_version"]),
                            "IMAGE_REVISION": selected.get("revision", REVISION)}
                block = SOURCE.split(f"      - name: {name}\n", 1)[1].split("\n      - name:", 1)[0].split("        run:", 1)[0]
                if "RELEASE_INDEX_REVISION: ${{ steps.pin.outputs.revision }}" in block:
                    step_env["RELEASE_INDEX_REVISION"] = selected.get("revision", "")
                if "INDEX_CHECK_DATABASE_URL: ${{ secrets.PROD_TINYCLOUD_DATABASE_URL }}" in block:
                    step_env["INDEX_CHECK_DATABASE_URL"] = index_dsn
                result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", script], cwd=root,
                                        env=step_env, capture_output=True, text=True)
                logs += result.stdout + result.stderr
                if sid: context[f"steps.{sid}.outcome"] = "success" if result.returncode == 0 else "failure"
                if result.returncode != 0: context["job.success"] = False
            report = summary.read_text() if summary.exists() else ""
            self.assertNotIn(canary, logs + report, "Sealed canary leaked")
            self.assertNotIn("index-db.invalid", logs + report, "Index database address leaked")
            self.assertFalse((root / ".phala-prod.env").exists(), "Sealed env was not cleaned")
            return {"success": context["job.success"], "events": json.loads(state.read_text())["events"],
                    "compose": compose_path.read_bytes(), "summary": report, "logs": logs,
                    "env_names": json.loads(state.read_text())["values"].get("env_names", []),
                    "sealed_sql_identity_fence": json.loads(state.read_text())["values"].get("sealed_sql_identity_fence")}

    def test_deploy_requires_explicit_sql_identity_fence(self):
        # 2026-11-28: a deploy that omitted the fence got the old default (true) and fenced
        # production SQL and writes. Without an explicit true/false nothing may run.
        for value in ("unset", ""):
            with self.subTest(value=value):
                result = self.run_deploy(N0, {"sql_identity_fence": value})
                self.assertFalse(result["success"])
                self.assertEqual(result["events"], [])
                self.assertIn("requires an explicit -f sql_identity_fence=false", result["logs"])
        # An explicit choice reaches the sealed env unchanged.
        for value in ("true", "false"):
            with self.subTest(value=value):
                result = self.run_deploy(N0, {"sql_identity_fence": value})
                self.assertTrue(result["success"], result["logs"])
                self.assertEqual(result["sealed_sql_identity_fence"], value)

    def test_recovery_current_pre_n0_and_reviewed_n0(self):
        for compose in (PRE_N0_TEMPLATE, PRE_N0, N0):
            with self.subTest(n0=compose == N0, template=compose == PRE_N0_TEMPLATE):
                result = self.run_deploy(compose)
                self.assertTrue(result["success"], "Authorized same-image recovery must work")
                self.assertIn("sealed-preflight", result["events"])
                self.assertEqual(result["events"].count("quota-put"), 2)
                self.assertEqual(result["compose"], N0 if compose == N0 else PRE_N0)
                self.assertNotIn("1.20.7", result["logs"] + result["summary"])

    def test_stats_token_is_optional_and_sealed_only_when_set(self):
        # TC-1482: an unset token must not block the deploy or reach the sealed file.
        unset = self.run_deploy()
        self.assertTrue(unset["success"], "An unset NODE_STATS_READ_TOKEN must not block the deploy")
        self.assertNotIn("NODE_STATS_READ_TOKEN", unset["env_names"])
        self.assertNotIn("NODE_STATS_READ_TOKEN", self.run_deploy(stats_token="")["env_names"])
        token = secrets.token_urlsafe(32)
        sealed = self.run_deploy(stats_token=token)
        self.assertTrue(sealed["success"])
        self.assertEqual(sealed["env_names"].count("NODE_STATS_READ_TOKEN"), 1)
        self.assertNotIn(token, sealed["logs"] + sealed["summary"], "Stats token leaked")
        broken = self.run_deploy(stats_token="first\nsecond")
        self.assertFalse(broken["success"])
        self.assertEqual(broken["events"].count("cvm-deploy"), 0, "A malformed token must fail before the CVM mutation")

    def test_stats_token_equal_to_the_admin_secret_or_too_short_is_refused_before_the_file(self):
        # TC-1482: the node keeps the route at 404 for these two values, which would
        # surface only as OpenKey's 503. The deploy refuses them with a constant message.
        cases = (("equal to the admin secret", ADMIN_VALUE, "::error::NODE_STATS_READ_TOKEN must differ from TINYCLOUD_ADMIN_SECRET"),
                 ("31 bytes", "a" * 31, "::error::NODE_STATS_READ_TOKEN must be at least 32 bytes"),
                 ("31 bytes padded to 40", "  " + "a" * 31 + "      ", "::error::NODE_STATS_READ_TOKEN must be at least 32 bytes"),
                 ("whitespace only", " " * 40, "::error::NODE_STATS_READ_TOKEN must be at least 32 bytes"),
                 ("15 two-byte characters (30 bytes)", "é" * 15, "::error::NODE_STATS_READ_TOKEN must be at least 32 bytes"))
        for label, value, message in cases:
            with self.subTest(label):
                refused = self.run_deploy(stats_token=value)
                self.assertFalse(refused["success"])
                self.assertIn(message, refused["logs"])
                self.assertEqual(refused["events"].count("cvm-deploy"), 0, "A refused token must fail before the CVM mutation")
                self.assertNotIn("whitelist-check", refused["events"], "The sealed file must not be written first")
                self.assertEqual(refused["env_names"], [])
                if value is not ADMIN_VALUE and value.strip():
                    self.assertNotIn(value.strip(), refused["logs"] + refused["summary"], "Stats token leaked")
        # Exactly 32 bytes (64 hex characters recommended) and two-byte characters counted as bytes pass.
        for value in ("b" * 32, secrets.token_hex(32), "é" * 16):
            with self.subTest(len(value.encode())):
                accepted = self.run_deploy(stats_token=value)
                self.assertTrue(accepted["success"], "A token of at least 32 bytes must be accepted")
                self.assertEqual(accepted["env_names"].count("NODE_STATS_READ_TOKEN"), 1)

    def test_deleted_stats_token_secret_fails_closed_once_the_name_is_allowed(self):
        # TC-1482: after the first deploy with the token, `allowed_envs` on the CVM contains
        # NODE_STATS_READ_TOKEN. A later deploy (also rollback and same-image recovery,
        # which use the same step) without the secret must fail in `sync.mjs --check`,
        # before `phala deploy`, with the guard's constant message.
        self.assertIn('phase = "complete whitelist validation";', SOURCE)
        self.assertIn("::error::allowed_envs synchronization failed during ${phase}; response details withheld.", SOURCE)
        self.assertEqual(GUARD_MESSAGE, "::error::allowed_envs synchronization failed during complete whitelist validation; "
                         "response details withheld.")
        for stats_token in (None, ""):
            with self.subTest(stats_token=stats_token):
                result = self.run_deploy(stats_token=stats_token, allowed_stats=True)
                self.assertFalse(result["success"])
                self.assertEqual(result["events"].count("cvm-deploy"), 0, "No CVM mutation may follow the failed check")
                self.assertIn("whitelist-check", result["events"])
                self.assertNotIn("whitelist-sync", result["events"])
                self.assertIn(GUARD_MESSAGE, result["logs"])
        # With the secret present the same CVM state deploys.
        kept = self.run_deploy(stats_token=secrets.token_hex(32), allowed_stats=True)
        self.assertTrue(kept["success"])
        self.assertEqual(kept["events"].count("cvm-deploy"), 1)
        # The pre-N0 rollback uses the same deploy step, so it is blocked the same way
        # (it succeeds when the secret is present).
        for stats_token, expected in ((None, 0), (secrets.token_hex(32), 1)):
            with self.subTest(rollback_with_token=stats_token is not None):
                rollback = self.run_deploy(N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"},
                                           approved_privacy="keep-json-file", stats_token=stats_token, allowed_stats=True)
                self.assertEqual(rollback["success"], bool(expected))
                self.assertEqual(rollback["events"].count("cvm-deploy"), expected)
                self.assertIn("whitelist-check", rollback["events"])

    def test_future_digest_gets_preflight_and_general_quota_restore(self):
        for switch in ("false", "true"):
            with self.subTest(switch_os_image=switch):
                result = self.run_deploy(PRE_N0_TEMPLATE, {"deploy_image_digest": "sha256:" + "a" * 64,
                    "image_version": "1.20.8", "rollback_image_version": "1.20.8", "rollback_image_revision": "a" * 40,
                    "switch_os_image": switch})
                self.assertTrue(result["success"])
                events = result["events"]
                self.assertIn("sealed-preflight", events)
                self.assertEqual(events.count("quota-put"), 2)
                self.assertLess(events.index("release-index-check-before"), events.index("cvm-deploy"))
                self.assertLess(events.index("ingress-health"), events.index("release-index-check-after"))
                self.assertIn(b"@sha256:" + b"a" * 64, result["compose"])

    def test_release_digest_substitutes_only_the_reviewed_n0_node_digest(self):
        # The reviewed template is N0 with its node digest normalized; the
        # source pin is irrelevant, the deployed pin is exactly the release.
        for source in (N0, RELEASE_N0):
            with self.subTest(source_pinned_release=source == RELEASE_N0):
                result = self.run_deploy(source, RELEASE)
                self.assertTrue(result["success"], "Released digest must deploy the reviewed N0 template")
                self.assertEqual(result["compose"], RELEASE_N0)
                self.assertIn("sealed-preflight", result["events"])
                self.assertEqual(result["events"].count("quota-put"), 2)
                self.assertIn("1.21.0-dstack", result["summary"])
                self.assertIn(RELEASE_REVISION, result["summary"])

    def test_n0_release_requires_truthful_release_labels(self):
        for name, releases in (("untagged", {}), ("tag elsewhere", {"1.21.0": ("d" * 40, "1.21.0")}),
                               ("crate disagrees", {"1.21.0": (RELEASE_REVISION, "1.20.7")})):
            with self.subTest(name):
                result = self.run_deploy(N0, RELEASE, releases=releases)
                self.assertFalse(result["success"])
                self.assertNotIn("sealed-preflight", result["events"])
                self.assertNotIn("cvm-deploy", result["events"])
                self.assertEqual(result["compose"], N0)
        with self.subTest("build path, not a recorded digest"):
            result = self.run_deploy(N0, {"deploy_image_digest": "", "image_version": "1.20.7", "rollback_image_version": "",
                                          "rollback_image_revision": ""}, build_digest=RELEASE_DIGEST,
                                     releases={"1.20.7": ("f" * 40, "1.20.7")})
            self.assertFalse(result["success"])
            self.assertNotIn("cvm-deploy", result["events"])
            self.assertEqual(result["compose"], N0)

    def test_release_must_descend_from_the_running_revision(self):
        digest = lambda ch: "sha256:" + ch * 64
        def release(version, revision, ch):
            return ({"deploy_image_digest": digest(ch), "image_version": version, "rollback_image_version": version,
                     "rollback_image_revision": revision}, {version: (revision, version)})
        for name, version, revision, ch, running, ok in (
                ("1.21.0 over running 1.20.6", "1.21.0", RELEASE_REVISION, "b", REVISION, True),
                ("1.20.5 downgrade", "1.20.5", OLD_REVISION, "d", REVISION, False),
                ("1.0.0 downgrade", "1.0.0", ANCIENT_REVISION, "e", REVISION, False),
                ("same revision as running", "1.21.0", RELEASE_REVISION, "b", RELEASE_REVISION, False),
                ("running revision unknown", "1.21.0", RELEASE_REVISION, "b", "", False)):
            with self.subTest(name):
                changes, releases = release(version, revision, ch)
                result = self.run_deploy(N0, changes, releases=releases, running=running)
                self.assertEqual(result["success"], ok)
                if not ok:
                    self.assertNotIn("cvm-deploy", result["events"])
                    self.assertEqual(result["compose"], N0)

    def test_config_only_deploy_needs_the_exact_running_image_digest(self):
        changes = {"deploy_image_digest": RELEASE_DIGEST, "image_version": "1.21.0", "rollback_image_version": "1.21.0",
                   "rollback_image_revision": RELEASE_REVISION}
        releases = {"1.21.0": (RELEASE_REVISION, "1.21.0")}
        native = "ghcr.io/tinycloudlabs/tinycloud-node@"
        for name, running, running_image, ok in (
                ("running image, new N0 compose", RELEASE_REVISION, native + RELEASE_DIGEST, True),
                ("same revision, other digest", RELEASE_REVISION, native + "sha256:" + "a" * 64, False),
                ("same revision, running image unreadable", RELEASE_REVISION, "", False),
                ("running revision unreadable", "", native + RELEASE_DIGEST, False)):
            with self.subTest(name):
                result = self.run_deploy(N0, changes, releases=releases, running=running, running_image=running_image)
                self.assertEqual(result["success"], ok)
                if ok:
                    self.assertIn("cvm-deploy", result["events"])
                    self.assertIn(RELEASE_DIGEST.encode(), result["compose"])
                else:
                    self.assertNotIn("cvm-deploy", result["events"])
                    self.assertEqual(result["compose"], N0)

    def test_config_only_deploy_checks_the_running_digest_catalog_not_newer_main(self):
        newer = INDEX_CATALOG.replace(
            "    ('idx_kv_write_epoch_seq',",
            "    ('idx_new_release_only', 'kv_write', ARRAY['epoch'], NULL, NULL),\n"
            "    ('idx_kv_write_epoch_seq',",
        )
        result = self.run_deploy(N0, RELEASE, releases=RELEASED, running=RELEASE_REVISION,
                                 running_image="ghcr.io/tinycloudlabs/tinycloud-node@" + RELEASE_DIGEST,
                                 checkout_catalog=newer,
                                 index_catalogs={RELEASE_REVISION: INDEX_CATALOG + "\nSELECT 'target_sql_must_not_run';\n"})
        self.assertTrue(result["success"], result["logs"])
        self.assertLess(result["events"].index("release-index-check-before"), result["events"].index("cvm-deploy"))
        self.assertLess(result["events"].index("cvm-deploy"), result["events"].index("release-index-check-after"))

    def test_unknown_ordinary_catalog_stops_deploy_without_using_main(self):
        malformed = INDEX_CATALOG.replace("NULL, NULL)", "NULL, (SELECT NULL))", 1)
        for catalogs in ({}, {RELEASE_REVISION: malformed}):
            with self.subTest(catalog_present=bool(catalogs)):
                result = self.run_deploy(N0, RELEASE, releases=RELEASED, index_catalogs=catalogs)
                self.assertFalse(result["success"])
                self.assertNotIn("cvm-deploy", result["events"])
                self.assertIn("No supported release index catalog", result["logs"])

    def test_12662_catalog_uses_the_reviewed_fallback_not_main(self):
        version = "1.26.62"
        revision = "b584a8efc54b378aee63805c26d3ae5c80b5d78b"
        reviewed = "a357ae89a6aaa39b269e32861e40e66e79a998ba"
        result = self.run_deploy(
            N0, {**RELEASE, "image_version": version, "rollback_image_version": version, "rollback_image_revision": revision},
            releases={version: (revision, version)}, running=revision,
            running_image="ghcr.io/tinycloudlabs/tinycloud-node@" + RELEASE_DIGEST, order=[revision],
            index_catalogs={reviewed: INDEX_CATALOG},
        )
        self.assertTrue(result["success"], result["logs"])
        self.assertIn(f"Release index catalog: {reviewed} (image revision {revision}).", result["logs"])
        self.assertIn("release-index-check-before", result["events"])
        self.assertIn("release-index-check-after", result["events"])

    def test_audited_n0_rollback_requires_reason_and_a_strictly_older_release(self):
        releases = {"1.20.6": (REVISION, "1.20.6"), "1.21.0": (RELEASE_REVISION, "1.21.0")}
        reason = "Incident: restore the last known-good node release"
        prior = {"rollback_release": "true", "rollback_reason": reason, "image_version": "1.20.6",
                 "deploy_image_digest": DIGEST, "rollback_image_version": "1.20.6",
                 "rollback_image_revision": REVISION}
        previous_revision = "50b0986a969af818a658ec92461cce7007e3b0a1"
        current_revision = "6ac29ed847ea691da8963fd6e71c9364c7bafba8"
        previous_digest = "sha256:55c26f455f793cb3d23d1675db566d7ecf4020c3156028ee61190c8e14d59be3"
        deployed_releases = {
            "1.25.13": (previous_revision, "1.25.13"),
            "1.25.17": (current_revision, "1.25.17"),
        }
        deployed_order = [previous_revision, current_revision]
        rollback_12513 = {
            "rollback_release": "true",
            "rollback_reason": reason,
            "image_version": "1.25.13",
            "deploy_image_digest": previous_digest,
            "rollback_image_version": "1.25.13",
            "rollback_image_revision": previous_revision,
        }
        accepted = self.run_deploy(
            N0, rollback_12513, running=current_revision, releases=deployed_releases, order=deployed_order)
        self.assertTrue(accepted["success"], accepted["logs"])
        self.assertEqual(accepted["compose"], N0.replace(DIGEST.encode(), previous_digest.encode()))
        self.assertIn(f"version 1.25.13-dstack; revision {previous_revision}", accepted["summary"])
        self.assertIn(f"@{previous_digest}", accepted["summary"])
        self.assertIn(reason, accepted["summary"])

        unrelated_revision = "8" * 40
        unrelated_releases = {**releases, "1.20.5": (unrelated_revision, "1.20.5")}
        rejected_cases = (
            ("missing reason", {**prior, "rollback_reason": ""}, RELEASE_REVISION, releases, ORDER,
             "rollback_reason"),
            ("multiline reason", {**prior, "rollback_reason": reason + "\nforged"}, RELEASE_REVISION, releases, ORDER,
             "single-line ASCII reason"),
            ("short reason", {**prior, "rollback_reason": "bad"}, RELEASE_REVISION, releases, ORDER,
             "12-300 character"),
            ("long reason", {**prior, "rollback_reason": "x" * 301}, RELEASE_REVISION, releases, ORDER,
             "12-300 character"),
            ("unsupported punctuation", {**prior, "rollback_reason": "Incident #510 should be denied"},
             RELEASE_REVISION, releases, ORDER, "12-300 character"),
            ("trimmed reason", {**prior, "rollback_reason": " " + reason}, RELEASE_REVISION, releases, ORDER,
             "12-300 character"),
            ("reason without rollback mode", {**prior, "rollback_release": "false",
             "image_version": "1.21.0", "deploy_image_digest": RELEASE_DIGEST,
             "rollback_image_version": "1.21.0", "rollback_image_revision": RELEASE_REVISION},
             REVISION, releases, ORDER, "rollback_reason"),
            ("pre-N0 rollback mode", {**prior, "rollback_pre_n0": "true"},
             RELEASE_REVISION, releases, ORDER, "cannot use rollback_pre_n0"),
            ("non-ancestor target", {**prior, "image_version": "1.21.0",
             "deploy_image_digest": RELEASE_DIGEST, "rollback_image_version": "1.21.0",
             "rollback_image_revision": RELEASE_REVISION},
             REVISION, releases, ORDER, "older release"),
            ("unrelated released image", {**prior, "image_version": "1.20.5",
             "deploy_image_digest": "sha256:" + "d" * 64, "rollback_image_version": "1.20.5",
             "rollback_image_revision": unrelated_revision},
             RELEASE_REVISION, unrelated_releases, ORDER, "older release"),
            ("unrecorded image", {**prior, "image_version": "1.20.5",
             "deploy_image_digest": "sha256:" + "d" * 64, "rollback_image_version": "1.20.5",
             "rollback_image_revision": unrelated_revision},
             RELEASE_REVISION, releases, ORDER, "Image tag does not resolve"),
            ("same revision as running", {
                **rollback_12513,
                "image_version": "1.25.17",
                "deploy_image_digest": RELEASE_DIGEST,
                "rollback_image_version": "1.25.17",
                "rollback_image_revision": current_revision,
            }, current_revision, deployed_releases, deployed_order, "strictly older"),
            ("rollback privacy mode", {**prior, "rollback_privacy_mode": "keep-json-file"},
             RELEASE_REVISION, releases, ORDER, "rollback_privacy_mode"),
            ("missing digest", {**prior, "deploy_image_digest": ""},
             RELEASE_REVISION, releases, ORDER, "exact image digest"),
        )
        for name, changes, running, known_releases, order, message in rejected_cases:
            with self.subTest(name=name):
                refused = self.run_deploy(N0, changes, running=running, releases=known_releases, order=order)
                self.assertFalse(refused["success"], refused["logs"])
                self.assertNotIn("cvm-deploy", refused["events"])
                self.assertEqual(refused["compose"], N0)
                self.assertIn(message, refused["logs"])
        not_main = self.run_deploy(
            N0, prior, ref="refs/heads/feature", running=RELEASE_REVISION, releases=releases)
        self.assertFalse(not_main["success"], not_main["logs"])
        self.assertIn("main dispatch", not_main["logs"])
        self.assertNotIn("cvm-deploy", not_main["events"])
        not_phala = self.run_deploy(
            N0, {**prior, "deploy_phala": "false"}, running=RELEASE_REVISION, releases=releases)
        self.assertFalse(not_phala["success"], not_phala["logs"])
        self.assertIn("Phala deployment", not_phala["logs"])
        self.assertNotIn("cvm-deploy", not_phala["events"])
        not_n0 = self.run_deploy(PRE_N0_TEMPLATE, prior, running=RELEASE_REVISION, releases=releases)
        self.assertFalse(not_n0["success"], not_n0["logs"])
        self.assertIn("only for the reviewed N0 compose", not_n0["logs"])
        self.assertNotIn("cvm-deploy", not_n0["events"])
        self.assertEqual(not_n0["compose"], PRE_N0_TEMPLATE)
        migration_incompatible = self.run_deploy(
            N0, prior, running=RELEASE_REVISION, releases=releases, migration_diff=True)
        self.assertFalse(migration_incompatible["success"], migration_incompatible["logs"])
        self.assertIn("migration sources differ from the running image", migration_incompatible["logs"])
        self.assertNotIn("cvm-deploy", migration_incompatible["events"])
        self.assertEqual(migration_incompatible["compose"], N0)

    def additive_rollback(self, *, added=(KEM_MIGRATION,), listed=None, db=None, db_fail=False, mutate=None):
        reason = "Incident: restore the last known-good node release"
        with tempfile.TemporaryDirectory() as directory:
            repo, target, running, allowlist = build_guard_repo(directory, added=added, listed=listed, mutate=mutate)
            inputs = {"rollback_release": "true", "rollback_reason": reason, "image_version": "1.26.33",
                      "deploy_image_digest": "sha256:" + "e" * 64, "rollback_image_version": "1.26.33",
                      "rollback_image_revision": target}
            return self.run_deploy(N0, inputs, running=running, releases={"1.26.33": (target, "1.26.33")}, order=[target, running],
                                   guard_fixture={"repo": repo, "allowlist": allowlist, "db": db or {}, "db_fail": db_fail})

    def test_rollback_across_an_allowlisted_additive_migration_checks_the_database_before_deploying(self):
        accepted = self.additive_rollback()
        self.assertTrue(accepted["success"], accepted["logs"])
        self.assertIn(f"additive migrations {KEM_MIGRATION} are allowlisted", accepted["logs"])
        self.assertIn("Authorized N0 release rollback", accepted["summary"])
        self.assertLess(accepted["events"].index("db-read"), accepted["events"].index("cvm-deploy"))
        # Identical migration sources behave as before: no database access.
        identical = self.additive_rollback(added=(), mutate=lambda repo: (repo / "unrelated.txt").write_text("x"))
        self.assertTrue(identical["success"], identical["logs"])
        self.assertNotIn("db-read", identical["events"])

    def test_rollback_refuses_before_any_database_read_unless_the_migration_diff_is_additive_and_allowlisted(self):
        def modify(repo):
            (repo / MIGRATIONS_DIR / f"{BASE_MIGRATION}.rs").write_text("// edited\n")
        def delete(repo):
            (repo / MIGRATIONS_DIR / f"{BASE_MIGRATION}.rs").unlink()
        def stray(repo):
            (repo / MIGRATIONS_DIR / "notes.txt").write_text("x")
        for label, kwargs, message in (("not on the allowlist", {"listed": ()}, "not on the additive-migration allowlist"),
                                       ("modified existing migration", {"mutate": modify}, "not an addition"),
                                       ("deleted migration", {"mutate": delete}, "not an addition"),
                                       ("extra file in the migrations tree", {"mutate": stray}, "not an addition")):
            with self.subTest(label):
                refused = self.additive_rollback(**kwargs)
                self.assertFalse(refused["success"], refused["logs"])
                self.assertIn("migration sources differ from the running image; database compatibility is not established", refused["logs"])
                self.assertIn(message, refused["logs"])
                self.assertNotIn("db-read", refused["events"])
                self.assertNotIn("cvm-deploy", refused["events"])

    def test_rollback_refuses_before_deploying_when_the_database_check_fails(self):
        for label, kwargs, message in (
                ("precondition fails", {"db": {"precondition": {KEM_MIGRATION: 3}}}, "does not hold"),
                ("row still registered", {"db": {"registered": {KEM_MIGRATION: 1}}}, "still lists"),
                ("query fails", {"db_fail": True}, "query failed")):
            with self.subTest(label):
                refused = self.additive_rollback(**kwargs)
                self.assertFalse(refused["success"], refused["logs"])
                self.assertIn(message, refused["logs"])
                self.assertIn("db-read", refused["events"])
                self.assertNotIn("cvm-deploy", refused["events"])

    def test_every_rollback_path_stops_below_the_lowest_version_of_the_running_release(self):
        reason = "Incident: restore the last known-good node release"
        audited = {"rollback_release": "true", "rollback_reason": reason}
        releases = {"1.20.6": (REVISION, "1.20.6"), "1.21.0": (RELEASE_REVISION, "1.21.0")}
        captured = {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}
        paths = (("audited release", audited, {"releases": releases, "running": RELEASE_REVISION}),
                 ("captured pre-N0", captured, {"approved_privacy": "keep-json-file", "running": RELEASE_REVISION}),
                 ("same-image recovery", {}, {"running": REVISION}))
        for name, changes, kwargs in paths:
            for lowest, ok, message in (("", True, "sets no lowest version"),
                                        (lowest_json("1.20.6"), True, "is not below 1.20.6"),
                                        (lowest_json("1.3.10"), True, "is not below 1.3.10"),
                                        (lowest_json("1.20.10"), False, "Rollback stopped: 1.20.6 is below 1.20.10"),
                                        ("{", False, "unparseable"),
                                        (lowest_json("1.20"), False, "not of the form X.Y.Z")):
                with self.subTest(name, lowest=lowest):
                    result = self.run_deploy(N0, changes, lowest=lowest, **kwargs)
                    self.assertEqual(result["success"], ok, result["logs"])
                    self.assertIn(message, result["logs"])
                    self.assertEqual("cvm-deploy" in result["events"], ok)
                    if not ok:
                        self.assertEqual(result["compose"], N0)
            # allow_non_descendant skips reading the running revision; it is no way past the check.
            with self.subTest(name, running="unknown"):
                result = self.run_deploy(N0, {**changes, "allow_non_descendant": "true"}, **{**kwargs, "running": ""})
                self.assertFalse(result["success"], result["logs"])
                self.assertIn("allow_non_descendant=true" if name == "audited release" else
                              "dispatch again without allow_non_descendant", result["logs"])
                self.assertNotIn("cvm-deploy", result["events"])

    def test_a_rollback_needs_nothing_from_the_live_node_before_the_deploy(self):
        releases = {"1.20.6": (REVISION, "1.20.6"), "1.21.0": (RELEASE_REVISION, "1.21.0")}
        result = self.run_deploy(N0, {"rollback_release": "true", "rollback_reason": "Incident: the node does not answer"},
                                 fail_at="health", lowest=lowest_json("1.20.6"), releases=releases, running=RELEASE_REVISION)
        self.assertIn("cvm-deploy", result["events"], result["logs"])
        before = set(result["events"][:result["events"].index("cvm-deploy")])
        self.assertFalse(before & {"node-healthz", "version-health", "ingress-health", "policy-probe",
                                   "quota-inventory", "quota-readback", "quota-put"}, before)

    def test_the_lowest_version_never_blocks_a_newer_release(self):
        result = self.run_deploy(N0, RELEASE, lowest="{")
        self.assertTrue(result["success"], result["logs"])

    def test_same_image_recovery_refuses_an_older_image_than_running(self):
        for compose in (PRE_N0_TEMPLATE, N0):
            with self.subTest(n0=compose == N0):
                result = self.run_deploy(compose, running=RELEASE_REVISION)
                self.assertFalse(result["success"])
                self.assertNotIn("cvm-deploy", result["events"])
                self.assertEqual(result["compose"], compose)
        with self.subTest("explicit rollback is exempt"):
            result = self.run_deploy(N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"},
                                     approved_privacy="keep-json-file", running=RELEASE_REVISION)
            self.assertTrue(result["success"])

    def test_n0_template_drift_refuses_release_digest(self):
        node_line = b"    image: ghcr.io/tinycloudlabs/tinycloud-node@" + DIGEST.encode() + b"\n"
        for name, compose in (("profile", N0.replace(b":-errors_slow}", b":-all_requests}")),
                              ("ingress", N0.replace(b"646b24738b6695966730d681ceda963e4a0f52659754847a8783523424010cda", b"e" * 64)),
                              ("approved pre-cap bytes", N0.replace(b"CLIENT_MAX_BODY_SIZE=95m", b"CLIENT_MAX_BODY_SIZE=32m")),
                              ("crlf", N0.replace(b"\n", b"\r\n")),
                              ("duplicate node", N0.replace(node_line, node_line * 2)),
                              ("quoted node", N0.replace(b"@" + DIGEST.encode(), b"@" + DIGEST.encode() + b"'").replace(
                                  b"image: ghcr.io/tinycloudlabs/tinycloud-node@", b"image: 'ghcr.io/tinycloudlabs/tinycloud-node@"))):
            with self.subTest(name):
                self.assertNotEqual(compose, N0)
                result = self.run_deploy(compose, RELEASE)
                self.assertFalse(result["success"])
                self.assertNotIn("cvm-deploy", result["events"])
                self.assertEqual(result["compose"], compose)

    def test_explicit_rollback_privacy_variants(self):
        for mode, expected in (("keep-json-file", PRE_N0), ("stop-future-local-logs", STOP_LOGS)):
            with self.subTest(mode=mode):
                result = self.run_deploy(N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": mode}, approved_privacy=mode)
                self.assertTrue(result["success"])
                self.assertEqual(result["compose"], expected)
                self.assertEqual(result["events"].count("quota-put"), 2)
                self.assertIn(mode, result["summary"])

    def test_missing_authorization_never_reaches_any_mutation(self):
        for compose, changes, mode in ((PRE_N0_TEMPLATE, {}, ""), (N0, {}, ""),
             (N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}, "keep-json-file"),
             (PRE_N0_TEMPLATE, {"deploy_image_digest": "sha256:" + "a" * 64, "image_version": "1.20.8",
                        "rollback_image_version": "1.20.8", "rollback_image_revision": "a" * 40}, "")):
            result = self.run_deploy(compose, {**changes, "authorize_quota_values": "false"}, approved_privacy=mode)
            self.assertFalse(result["success"])
            self.assertEqual(result["events"], [])
            self.assertEqual(result["compose"], compose)

    def test_wrong_hash_and_artifact_paths_refuse_before_mutation(self):
        wrong = N0.replace(b":-errors_slow}", b":-all_requests}")
        self.assertFalse(self.run_deploy(wrong)["success"])
        for error in ("drift", "missing", "symlink", "stop-drift", "root-symlink"):
            result = self.run_deploy(N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": "stop-future-local-logs"},
                                     artifact_error=error, approved_privacy="stop-future-local-logs")
            self.assertFalse(result["success"])
            self.assertNotIn("cvm-deploy", result["events"])
            self.assertEqual(result["compose"], N0)

    def test_rollback_privacy_is_explicit_approved_and_exclusive(self):
        for changes, approval in (({"rollback_pre_n0": "true"}, ""),
             ({"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}, ""),
             ({"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}, "stop-future-local-logs"),
             ({"rollback_privacy_mode": "stop-future-local-logs"}, "stop-future-local-logs")):
            result = self.run_deploy(N0, changes, approved_privacy=approval)
            self.assertFalse(result["success"])
            self.assertEqual(result["events"], [])

    def test_missing_authority_or_billing_secret_is_pre_mutation_failure(self):
        for authority in (None, "unknown"):
            result = self.run_deploy(N0, authority=authority)
            self.assertFalse(result["success"])
            self.assertEqual(result["events"], [])
        result = self.run_deploy(N0, missing_billing=True)
        self.assertFalse(result["success"])
        self.assertEqual(result["events"], [])
        self.assertEqual(result["compose"], N0)

    def test_dispatch_main_and_digest_pins_are_required(self):
        for event, ref, changes in (("push", "refs/heads/main", {}), ("workflow_dispatch", "refs/tags/v1.20.6", {}),
                                    ("workflow_dispatch", "refs/heads/main", {"deploy_image_digest": ""})):
            result = self.run_deploy(N0, changes, event=event, ref=ref)
            self.assertFalse(result["success"])
            self.assertEqual(result["events"], [])

    def test_wrong_oci_labels_refuse_before_compose_or_cvm_mutation(self):
        for label, revision in (("1.20.6", None), (None, "f" * 40)):
            result = self.run_deploy(N0, oci_label=label, oci_revision=revision)
            self.assertFalse(result["success"])
            self.assertNotIn("cvm-deploy", result["events"])
            self.assertEqual(result["compose"], N0)

    def test_normal_build_deployment_keeps_preflight_and_general_quota(self):
        result = self.run_deploy(PRE_N0_TEMPLATE, {"deploy_image_digest": "", "image_version": "1.20.7",
                                        "rollback_image_version": "", "rollback_image_revision": ""},
                                 build_digest="sha256:" + "f" * 64)
        self.assertTrue(result["success"])
        events = result["events"]
        self.assertIn("sealed-preflight", events)
        self.assertEqual(events.count("quota-put"), 2)
        self.assertLess(events.index("release-index-check-before"), events.index("cvm-deploy"))
        self.assertLess(events.index("ingress-health"), events.index("release-index-check-after"))

    def test_unreleased_digest_and_captured_rollback_are_not_substitutable(self):
        future = {"deploy_image_digest": "sha256:" + "a" * 64, "image_version": "1.20.8",
                  "rollback_image_version": "1.20.8", "rollback_image_revision": "a" * 40}
        rollback = {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}
        for changes, mode in ((future, ""), ({**future, **rollback}, "keep-json-file"), ({**RELEASE, **rollback}, "keep-json-file")):
            result = self.run_deploy(N0, changes, approved_privacy=mode)
            self.assertFalse(result["success"])
            self.assertNotIn("cvm-deploy", result["events"])
            self.assertEqual(result["compose"], N0)
        result = self.run_deploy(N0, {"deploy_image_digest": "", "image_version": "1.20.7",
                                      "rollback_image_version": "", "rollback_image_revision": ""},
                                 build_digest="sha256:" + "f" * 64)
        self.assertFalse(result["success"])
        self.assertNotIn("cvm-deploy", result["events"])
        self.assertEqual(result["compose"], N0)

    def test_named_keys_gate_is_sealed_as_a_literal_flag_without_ssh_keys(self):
        # TC-1777: the flip is a workflow input, so the sealed file (the only CVM env source)
        # carries the flag on every dispatch. TC-3838: it never carries DSTACK_AUTHORIZED_KEYS.
        for value in ("false", "true"):
            with self.subTest(value=value):
                result = self.run_deploy(changes={"named_keys_v1": value})
                self.assertTrue(result["success"])
                self.assertEqual(result["env_names"].count("NAMED_KEYS_V1"), 1)
                self.assertNotIn("DSTACK_AUTHORIZED_KEYS", result["env_names"])
                sealed = {event for event in result["events"] if event.startswith("sealed-named-keys-v1=")}
                self.assertEqual(sealed, {"sealed-named-keys-v1=" + value})

    def test_named_keys_gate_other_than_true_or_false_is_refused_before_the_file(self):
        for value in ("", "TRUE", "1", "yes", "maybe", "true "):
            with self.subTest(value=value):
                refused = self.run_deploy(changes={"named_keys_v1": value})
                self.assertFalse(refused["success"])
                self.assertEqual(refused["events"].count("cvm-deploy"), 0, "A bad flag must fail before the CVM mutation")
                self.assertNotIn("whitelist-check", refused["events"], "The sealed file must not be written first")
                if value:
                    self.assertIn("::error::named_keys_v1 must be exactly true or false", refused["logs"])

    def run_preflight(self, compose, named_keys):
        # Only the preflight step, against the fake docker: the compose it reads is the test input.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binaries = root / "bin"; binaries.mkdir()
            binary = binaries / "docker"; binary.write_text(CLI); binary.chmod(0o700)
            (root / "docker-compose.dstack-postgres.yaml").write_bytes(compose)
            state = root / "state"; state.write_text(json.dumps({"events": [], "values": {}}))
            env = {"PATH": str(binaries) + ":" + str(Path(sys.executable).parent) + ":/usr/bin:/bin", "TEST_STATE": str(state),
                   "TINYCLOUD_ENCRYPTION_NETWORK__NAMED_KEYS_V1": named_keys}
            result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", shell_for_step("Preflight sealed runtime configuration")],
                                    cwd=root, env=env, capture_output=True, text=True)
            return result.returncode, json.loads(state.read_text())["events"], result.stdout + result.stderr

    def test_preflight_validates_the_named_keys_gate_with_the_composed_ledger_path(self):
        ledger = "/var/lib/tinycloud/ledger/deletions.jsonl"
        for value in ("false", "true"):
            with self.subTest(value=value):
                result = self.run_deploy(changes={"named_keys_v1": value})
                self.assertTrue(result["success"])
                self.assertIn(f"preflight-named-keys={value} ledger={ledger}", result["events"])

    def test_preflight_refuses_the_gate_without_a_ledger_path_only_when_it_is_on(self):
        no_path = CURRENT.replace(b"      TINYCLOUD_ENCRYPTION_NETWORK__DELETION_LEDGER_PATH: /var/lib/tinycloud/ledger/deletions.jsonl\n", b"")
        self.assertNotEqual(no_path, CURRENT)
        code, events, logs = self.run_preflight(no_path, "false")
        self.assertEqual(code, 0, "Gate off without a path must keep passing")
        self.assertIn("preflight-named-keys=false ledger=<absent>", events)
        code, events, logs = self.run_preflight(no_path, "true")
        self.assertNotEqual(code, 0, "Gate on without a ledger path must fail the preflight")
        self.assertIn("preflight-named-keys=true ledger=<absent>", events)
        self.assertIn("deletion_ledger_path is required", logs)
        code, events, logs = self.run_preflight(CURRENT, "true")
        self.assertEqual(code, 0, "Gate on with the composed ledger path must pass")

    def test_last_restart_precedes_health_inventory_and_quota(self):
        result = self.run_deploy(N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}, approved_privacy="keep-json-file")
        self.assertTrue(result["success"])
        events = result["events"]
        self.assertLess(events.index("final-restart"), events.index("ingress-health"))
        self.assertLess(events.index("ingress-health"), events.index("quota-inventory"))
        self.assertLess(events.index("quota-inventory"), events.index("quota-put"))
        self.assertLess(events.index("quota-readback"), events.index("policy-probe"))

    def test_explicit_rollbacks_skip_the_new_client_catalog_and_checks(self):
        for inputs, options in (
            ({"rollback_release": "true", "rollback_reason": "Incident: restore the prior node release"},
             {"running": RELEASE_REVISION, "releases": {"1.20.6": (REVISION, "1.20.6")}}),
            ({"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"},
             {"approved_privacy": "keep-json-file"}),
        ):
            with self.subTest(inputs=inputs):
                result = self.run_deploy(N0, inputs, **options, fail_at="index-install",
                                         index_catalogs={}, index_credential=False)
                self.assertTrue(result["success"], result["logs"])
                self.assertEqual(result["events"].count("cvm-deploy"), 1)
                self.assertFalse(any(event.startswith(("index-client-", "release-index-check-")) for event in result["events"]))
                self.assertIn("Release index checks skipped for an explicit rollback", result["logs"])

    def test_missing_index_credential_blocks_ordinary_deploy(self):
        result = self.run_deploy(index_credential=False)
        self.assertFalse(result["success"])
        self.assertNotIn("cvm-deploy", result["events"])
        self.assertIn("::error::Release index check did not pass.", result["logs"])

    def test_index_client_requirements_are_explicit_and_hash_locked(self):
        rows = (ROOT / "scripts/ci/release-index-client.txt").read_text().splitlines()
        deps = [re.fullmatch(r"([a-z-]+)==[0-9.]+ --hash=sha256:[0-9a-f]{64}", row)
                for row in rows if row and not row.startswith("#")]
        self.assertTrue(all(deps))
        self.assertCountEqual([row[1] for row in deps], ["psycopg", "psycopg-binary", "typing-extensions"])

    def test_index_check_failure_before_deploy_stops_cvm_mutation(self):
        result = self.run_deploy(fail_at="index-before")
        self.assertFalse(result["success"])
        self.assertIn("release-index-check-before", result["events"])
        self.assertNotIn("cvm-deploy", result["events"])
        self.assertNotIn("release-index-check-after", result["events"])
        self.assertIn("::error::Release index check did not pass.", result["logs"])

    def test_index_check_failure_after_health_reports_failure_without_rolling_back(self):
        result = self.run_deploy(fail_at="index-after")
        self.assertFalse(result["success"])
        events = result["events"]
        self.assertEqual(events.count("cvm-deploy"), 1)
        self.assertLess(events.index("release-index-check-before"), events.index("cvm-deploy"))
        self.assertLess(events.index("ingress-health"), events.index("release-index-check-after"))
        self.assertLess(events.index("quota-readback"), events.index("release-index-check-after"))
        self.assertIn("::error::Release index check did not pass.", result["logs"])

    def test_partial_restart_or_quota_failure_is_loudly_unverified(self):
        for failure in ("deploy", "sync", "health", "quota"):
            with self.subTest(phase=failure):
                result = self.run_deploy(N0, {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"},
                                         fail_at=failure, approved_privacy="keep-json-file")
                self.assertFalse(result["success"])
                self.assertIn("OVERRIDES UNVERIFIED", result["summary"])

    def test_slow_cvm_ready_wait_continues_once_the_node_serves_the_version(self):
        # phala's 300 s ready wait can end while the CVM is still starting. The step then polls the
        # node's own /healthz and /version and continues into sync, health and quota as usual.
        for changes in ({}, {"rollback_pre_n0": "true", "rollback_privacy_mode": "keep-json-file"}):
            with self.subTest(rollback=bool(changes)):
                result = self.run_deploy(N0, changes, fail_at="slow-ready", approved_privacy=changes.get("rollback_privacy_mode", ""))
                self.assertTrue(result["success"], result["logs"])
                events = result["events"]
                self.assertEqual(events.count("cvm-deploy"), 1, "The deploy is never repeated")
                self.assertEqual(events.count("node-healthz"), 1)
                self.assertLess(events.index("cvm-deploy"), events.index("node-healthz"))
                self.assertLess(events.index("node-healthz"), events.index("whitelist-sync"))
                self.assertLess(events.index("whitelist-sync"), events.index("quota-inventory"))
                self.assertEqual(events.count("quota-put"), 2)
                self.assertIn("ready wait ended before the CVM reported ready", result["logs"])
                self.assertNotIn(PHALA_READY_TIMEOUT, result["logs"], "CLI output is never forwarded")
                self.assertNotIn("OVERRIDES UNVERIFIED", result["summary"])

    def test_slow_cvm_ready_wait_fails_closed_on_another_version(self):
        result = self.run_deploy(N0, fail_at="slow-ready-stale")
        self.assertFalse(result["success"])
        events = result["events"]
        polls = int(NODE_READY_EXTRA_WAIT_SECONDS) // 10 + 1
        self.assertEqual(events.count("node-healthz"), polls, "The wait is bounded by the job setting")
        self.assertNotIn("whitelist-sync", events)
        self.assertNotIn("quota-put", events)
        self.assertIn("did not answer healthy at version 1.20.6", result["logs"])
        self.assertIn("OVERRIDES UNVERIFIED", result["summary"])

    def test_other_deploy_failures_and_a_ready_deploy_never_wait_for_the_node(self):
        failed = self.run_deploy(N0, fail_at="deploy")
        self.assertFalse(failed["success"])
        self.assertNotIn("node-healthz", failed["events"])
        self.assertIn("::error::Phala deployment failed; inspect the private control plane", failed["logs"])
        ready = self.run_deploy(N0)
        self.assertTrue(ready["success"])
        self.assertNotIn("node-healthz", ready["events"])
        self.assertNotIn("ready wait ended", ready["logs"])

    def test_billing_authority_after_restart_is_read_only_and_cold_cache_safe(self):
        result = self.run_deploy(authority="billing")
        self.assertTrue(result["success"])
        self.assertNotIn("quota-put", result["events"])
        self.assertIn("billing-authoritative", result["summary"])

    def test_policy_failure_cannot_skip_already_verified_quota(self):
        result = self.run_deploy(N0, fail_at="policy")
        self.assertFalse(result["success"])
        self.assertEqual(result["events"].count("quota-put"), 2)
        self.assertNotIn("OVERRIDES UNVERIFIED", result["summary"])

    def test_quota_failure_does_not_skip_the_post_deploy_gates(self):
        # TC-4534: a failed quota verification must not skip the read-only gates (and so the signing
        # steps after them); the job still ends red and says the overrides are unverified.
        result = self.run_deploy(N0, fail_at="quota")
        self.assertFalse(result["success"])
        self.assertIn("policy-probe", result["events"])
        self.assertIn("release-index-check-after", result["events"])
        self.assertIn("OVERRIDES UNVERIFIED", result["summary"])

    def test_post_index_check_is_final_and_watch_accepts_failed_deploy_job(self):
        deploy_job, watch = SOURCE.split("\n  promote-watch:\n", 1)
        deploy_job = deploy_job.split("\n  deploy-phala:\n", 1)[1]
        names = re.findall(r"^      - name: (.+)$", deploy_job, re.MULTILINE)
        self.assertEqual(names[-1], "Verify release indexes after deploy")
        for prior in ("Restore storage quota overrides", "Capture the deployed app-compose.json",
                      "Sign provenance for the deployed app-compose.json", "Keep the deployed app-compose.json",
                      "Verify the OS image after deploy"):
            self.assertLess(names.index(prior), names.index("Verify release indexes after deploy"))
        condition = re.search(r"^    if: \$\{\{ (.+) \}\}$", watch, re.MULTILINE)[1]
        self.assertIn("always()", condition)
        for status in ("success", "failure", "skipped", "cancelled"):
            with self.subTest(status=status):
                self.assertEqual(enabled(condition, {"job.success": status == "success", "needs.deploy-phala.result": status}),
                                 status in ("success", "failure"))

    def test_provenance_runs_only_after_a_verified_deploy(self):
        def condition(name):
            found = re.search(r"      - name: " + re.escape(name) + r"\n(?:        id: \w+\n)?        if: \$\{\{ (.*) \}\}\n", SOURCE)
            return found[1]
        gates = ("deploy", "version_check", "ingress_check", "policy_routes", "identity_root", "named_keys")
        verified = {f"steps.{gate}.outcome": "success" for gate in gates}
        capture = condition("Capture the deployed app-compose.json")
        self.assertTrue(enabled(capture, {**verified, "steps.quotas.outcome": "failure"}))
        self.assertTrue(enabled(capture, {**verified, "steps.named_keys.outcome": "skipped", "inputs.rollback_pre_n0": True}))
        for gate in gates:
            for outcome in ("failure", "skipped"):
                with self.subTest(gate=gate, outcome=outcome):
                    self.assertFalse(enabled(capture, {**verified, f"steps.{gate}.outcome": outcome}))
        for name in ("Sign provenance for the deployed app-compose.json", "Keep the deployed app-compose.json"):
            self.assertTrue(enabled(condition(name), {"steps.compose.outcome": "success", "steps.quotas.outcome": "failure"}))
            for outcome in ("failure", "skipped"):
                self.assertFalse(enabled(condition(name), {"steps.compose.outcome": outcome}))

    # TC-3881: post-deploy read-only verification retries one transient read; mutations are never retried.
    READ_STUB = textwrap.dedent(r"""\
        #!/usr/bin/env bash
        n=$(( $(cat "$READ_COUNT") + 1 )); echo "$n" >"$READ_COUNT"
        case "$(sed -n "${n}p" "$READ_SCRIPT")" in
          ok) printf '%s\n' "$READ_BODY" ;;
          fail) echo "SECRET-BODY-MUST-NOT-LOG"; echo "SECRET-BODY-MUST-NOT-LOG" >&2; exit 22 ;;
          *) echo "stub called too often" >&2; exit 9 ;;
        esac
        """)

    def run_read_retry(self, tool, responses, *, script, env_extra=None):
        """Run workflow/helper bash with a stubbed `tool` that plays `responses` (ok|fail per call)."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binaries = root / "bin"; binaries.mkdir()
            stub = binaries / tool; stub.write_text(self.READ_STUB); stub.chmod(0o700)
            git = binaries / "git"; git.write_text("#!/usr/bin/env bash\nexit 0\n"); git.chmod(0o700)
            (root / "scripts/ci").mkdir(parents=True)
            (root / "scripts/ci/retry-read.sh").write_bytes((ROOT / "scripts/ci/retry-read.sh").read_bytes())
            (root / "docker-compose.dstack-postgres.yaml").write_bytes(CURRENT)
            (root / "read_script").write_text("\n".join(responses) + "\n")
            (root / "read_count").write_text("0")
            env = {"PATH": str(binaries) + ":/usr/bin:/bin", "READ_SCRIPT": str(root / "read_script"), "READ_COUNT": str(root / "read_count"),
                   "READ_RETRY_PAUSE": "0", "GITHUB_STEP_SUMMARY": str(root / "summary"), "IMAGE_REVISION": REVISION, "TMPDIR": directory,
                   "READ_BODY": '{"identityRoot":"sealed"}'}
            env.update(env_extra or {})
            result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", script], cwd=root, env=env, capture_output=True, text=True)
            logs = result.stdout + result.stderr
            self.assertNotIn("SECRET-BODY-MUST-NOT-LOG", logs, "A response body was logged")
            return result, int((root / "read_count").read_text()), (root / "summary").read_text() if (root / "summary").exists() else ""

    def test_identity_root_read_retries_one_transient_failure(self):
        step = shell_for_step("Verify the identity root opened from root_wrap")
        result, calls, summary = self.run_read_retry("curl", ["ok"], script=step)
        self.assertEqual((result.returncode, calls), (0, 1), result.stderr)
        result, calls, summary = self.run_read_retry("curl", ["fail", "ok"], script=step)
        self.assertEqual((result.returncode, calls), (0, 2), result.stderr)
        self.assertIn("read attempt 1/2 failed with exit code 22", result.stderr)
        self.assertIn("Identity root: `sealed`", summary)

    def test_identity_root_read_fails_closed_after_a_second_failure(self):
        step = shell_for_step("Verify the identity root opened from root_wrap")
        result, calls, summary = self.run_read_retry("curl", ["fail", "fail", "ok"], script=step)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, 2, "Exactly one retry, never a third read")
        self.assertIn("read failed after 2 attempts (last exit code 22)", result.stderr)
        self.assertEqual(summary, "")

    def test_read_retry_helper_passes_stdout_whole_and_keeps_the_exit_code(self):
        big = "x" * 100000  # over a 64 KiB pipe (TC-3928)
        result, calls, _ = self.run_read_retry("phala", ["fail", "ok"], env_extra={"READ_BODY": big},
            script='bash scripts/ci/retry-read.sh phala api /cvms/tinycloud-node/compose_file >out; wc -c <out')
        self.assertEqual((result.returncode, calls, result.stdout.strip()), (0, 2, str(len(big) + 1)))
        result, calls, _ = self.run_read_retry("phala", ["fail", "fail"],
            script='rc=0; bash scripts/ci/retry-read.sh phala api /x >out || rc=$?; echo "rc=${rc}"; wc -c <out')
        self.assertEqual((calls, result.stdout.split()), (2, ["rc=22", "0"]), "A failed attempt prints nothing")

    def test_mutating_steps_never_use_the_read_retry(self):
        for name in ("Deploy to Phala Cloud", "Restore storage quota overrides"):
            self.assertNotIn("retry-read.sh", shell_for_step(name), name)
        self.assertNotIn("retry-read.sh", (ROOT / "scripts/ci/reconcile-quota.py").read_text())

    def test_three_shell_blocks_keep_strict_runtime_options(self):
        probe = """
        require_strict() {
          for option in errexit nounset pipefail; do
            case ":${SHELLOPTS}:" in
              *:"${option}":*) ;;
              *) return 89 ;;
            esac
          done
          builtin printf 'strict\\n' >> "$SHELL_PROBE"
        }
        python3() { require_strict; }
        gh() { require_strict; }
        printf() { require_strict || return; builtin printf "$@"; }
        """
        for name in ("Restore storage quota overrides", "Report unverified storage overrides", "Dispatch Write Probe promote watch"):
            with self.subTest(step=name), tempfile.TemporaryDirectory() as directory:
                startup = Path(directory) / "startup"
                startup.write_text(textwrap.dedent(probe))
                trace = Path(directory) / "probe"
                subprocess.run(["bash", "--noprofile", "--norc", "-c", shell_for_step(name)],
                    env={"PATH": "/usr/bin:/bin", "BASH_ENV": str(startup), "SHELL_PROBE": str(trace),
                         "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary"), "IMAGE": "", "GITHUB_REPOSITORY": "synthetic/repository"},
                    capture_output=True, text=True)
                self.assertEqual(trace.read_text().splitlines(), ["strict"])

    def test_documented_recovery_rollback_and_release_commands(self):
        text = (ROOT / "docs/releasing.md").read_text()
        for heading, count, compose in (("### Emergency same-image recovery (12c)", 1, CURRENT),
                                        ("### Audited rollback to a prior N0 release", 1, N0),
                                        ("### TC-1302 captured pre-N0 rollback", 2, CURRENT),
                                        ("### Main release with N0 log shipping (one dispatch)", 1, N0)):
            self.assertTrue(heading in text, "Copy-paste recovery contract is missing")
            section = text.split(heading, 1)[1].split("\n### ", 1)[0].split("\n## ", 1)[0]
            commands = re.findall(r"```sh\n(gh workflow run docker.yml.*?)\n```", section, re.S)
            self.assertEqual(len(commands), count)
            for command in commands:
                command = command.replace("<release-dstack-digest>", "b" * 64).replace("<release-commit-sha>", RELEASE_REVISION)
                tokens = shlex.split(command.replace("\\\n", " "))
                self.assertEqual(tokens[:6], ["gh", "workflow", "run", "docker.yml", "-R", "TinyCloudLabs/tinycloud-node"])
                self.assertEqual(tokens[tokens.index("--ref") + 1], "main")
                inputs = dict(tokens[index + 1].split("=", 1) for index, value in enumerate(tokens) if value == "-f")
                # Copy-paste commands must state the fence; run_deploy's default must not paper over an omission.
                self.assertEqual(inputs.get("sql_identity_fence"), "false", f"{heading}: production commands state -f sql_identity_fence=false")
                mode = inputs.get("rollback_privacy_mode", "")
                rollback_args = {}
                if heading == "### Audited rollback to a prior N0 release":
                    rollback_args = {
                        "releases": {"1.25.13": ("50b0986a969af818a658ec92461cce7007e3b0a1", "1.25.13"),
                                     "1.25.17": (RELEASE_REVISION, "1.25.17")},
                        "running": RELEASE_REVISION,
                        "order": ["50b0986a969af818a658ec92461cce7007e3b0a1", RELEASE_REVISION],
                    }
                result = self.run_deploy(compose, inputs, approved_privacy=mode, **rollback_args)
                self.assertTrue(result["success"], f"{heading}: {result['logs']}")
                inputs.pop("authorize_quota_values")
                denied = self.run_deploy(compose, inputs, missing_authorization=True,
                                         approved_privacy=mode, **rollback_args)
                self.assertFalse(denied["success"])
                self.assertEqual(denied["events"], [])


class RollbackMigrationGuardTests(unittest.TestCase):
    """scripts/ci/rollback-migration-guard.py against real git history and a recording psql."""

    def guard(self, built, *, database=True, db=None, db_fail=False, dsn=True, allowlist=None, drop_allowlist=False):
        repo, target, running, listed = built
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binaries = root / "bin"; binaries.mkdir()
            psql = binaries / "psql"; psql.write_text(CLI); psql.chmod(0o700)
            state = root / "state"; state.write_text(json.dumps({"events": [], "values": {}}))
            canary = secrets.token_urlsafe(32)
            CANARIES.append(canary)
            env = {"PATH": str(binaries) + ":" + str(Path(sys.executable).parent) + ":/usr/bin:/bin", "HOME": directory,
                   "TEST_STATE": str(state), "TEST_DB": json.dumps(db or {}), "TEST_DB_FAIL": str(db_fail).lower()}
            if dsn:
                env["ROLLBACK_DATABASE_URL"] = "postgres://node:" + canary + "@db.invalid/prod"
            allow = root / "allowlist.json"
            if not drop_allowlist:
                allow.write_bytes(listed if allowlist is None else allowlist)
            result = subprocess.run([sys.executable, str(GUARD_SCRIPT), *(["--database"] if database else []),
                                     target, running, "--allowlist", str(allow)],
                                    cwd=repo, env=env, capture_output=True, text=True)
            events = json.loads(state.read_text())["events"]
        self.assertNotIn(canary, result.stdout + result.stderr, "database URL leaked")
        return result, events

    def assertRefused(self, built, message, *, reads_database=False, **kwargs):
        result, events = self.guard(built, **kwargs)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stdout)
        self.assertEqual("db-read" in events, reads_database)

    def test_additive_allowlisted_migration_is_accepted_after_its_database_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            result, events = self.guard(build_guard_repo(directory))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(events, ["db-read"])
        # Without --database only the source half runs (the workflow's pin step).
        with tempfile.TemporaryDirectory() as directory:
            result, events = self.guard(build_guard_repo(directory), database=False, dsn=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(events, [])

    def test_identical_migration_sources_are_accepted_without_a_database(self):
        with tempfile.TemporaryDirectory() as directory:
            built = build_guard_repo(directory, added=(), mutate=lambda repo: (repo / "unrelated.txt").write_text("x"))
            result, events = self.guard(built, dsn=False, drop_allowlist=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(events, [])

    def test_added_migration_not_on_the_allowlist_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory, listed=()), "not on the additive-migration allowlist")
        with tempfile.TemporaryDirectory() as directory:
            # One listed, one not: the whole rollback is refused.
            built = build_guard_repo(directory, added=(KEM_MIGRATION, OTHER_MIGRATION), listed=(KEM_MIGRATION,))
            self.assertRefused(built, f"migration {OTHER_MIGRATION} is not on the additive-migration allowlist")

    def test_modified_deleted_and_stray_files_are_refused_even_next_to_an_allowlisted_addition(self):
        def modify(repo):
            (repo / MIGRATIONS_DIR / f"{BASE_MIGRATION}.rs").write_text("// edited\n")
        def delete(repo):
            (repo / MIGRATIONS_DIR / f"{BASE_MIGRATION}.rs").unlink()
        def rename(repo):
            (repo / MIGRATIONS_DIR / f"{BASE_MIGRATION}.rs").rename(repo / MIGRATIONS_DIR / "m20260102_000000_renamed.rs")
        def stray(repo):
            (repo / MIGRATIONS_DIR / "notes.txt").write_text("x")
        def nested(repo):
            (repo / MIGRATIONS_DIR / "sub").mkdir()
            (repo / MIGRATIONS_DIR / "sub" / f"{OTHER_MIGRATION}.rs").write_text("x")
        for label, mutate in (("modified", modify), ("deleted", delete), ("renamed", rename), ("stray file", stray), ("nested", nested)):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.assertRefused(build_guard_repo(directory, mutate=mutate), "not an addition")

    def test_allowlisted_migration_edited_after_review_is_refused(self):
        def edit(repo):
            (repo / MIGRATIONS_DIR / f"{KEM_MIGRATION}.rs").write_text("// not the reviewed content\n")
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory, mutate=edit), "differs from the reviewed allowlisted content")

    def test_registry_changes_beyond_registering_the_migration_are_refused(self):
        for label, extra in (("extra registration", "pub mod m20270101_000000_unlisted;\n"),
                             ("unrelated code", "pub fn backdoor() {}\n")):
            def mutate(repo, extra=extra):
                registry = repo / MIGRATIONS_DIR / "mod.rs"
                registry.write_text(registry.read_text() + extra)
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.assertRefused(build_guard_repo(directory, mutate=mutate), "registry changes more than registering")
        def unregister(repo):
            (repo / MIGRATIONS_DIR / "mod.rs").write_text(registry_source([BASE_MIGRATION]))
        with self.subTest("added file never registered"), tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory, mutate=unregister), "registry changes more than registering")

    @staticmethod
    def edit_registry(edit):
        def mutate(repo):
            registry = repo / MIGRATIONS_DIR / "mod.rs"
            registry.write_bytes(edit(registry.read_bytes()))
        return mutate

    def test_registry_removals_rewrites_and_code_with_trailing_comments_are_refused(self):
        box = f"Box::new({KEM_MIGRATION}::Migration),".encode()
        for label, edit in (
                ("removed existing line", lambda raw: raw.replace(b"pub struct Migrator;\n", b"")),
                ("rewritten existing line", lambda raw: raw.replace(b"pub struct Migrator;", b"pub struct Migrator2;")),
                ("extra code with a trailing comment", lambda raw: raw.replace(b"    ]\n", b"        Box::new(evil::Migration), // note\n    ]\n")),
                ("registration with a trailing comment", lambda raw: raw.replace(box, box + b" // note"))):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.assertRefused(build_guard_repo(directory, mutate=self.edit_registry(edit)), "registry changes more than registering")

    def test_characters_rustc_treats_as_whitespace_inside_one_line_cannot_hide_code(self):
        # str.splitlines() would split at these and skip the fragment; rustc compiles it as one line.
        box = f"Box::new({KEM_MIGRATION}::Migration),".encode()
        for label, char in (("vertical tab", b"\x0b"), ("form feed", b"\x0c"), ("carriage return", b"\r"),
                            ("next line U+0085", "\u0085".encode()), ("line separator U+2028", "\u2028".encode()),
                            ("plain non-ASCII", "é".encode()), ("file separator", b"\x1c"), ("delete", b"\x7f")):
            edit = lambda raw, char=char: raw.replace(box, box + char + b"Box::new(evil::Migration),")
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.assertRefused(build_guard_repo(directory, mutate=self.edit_registry(edit)), "control or non-ASCII")

    def test_allowlisted_migration_whose_precondition_fails_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory), "does not hold",
                               db={"precondition": {KEM_MIGRATION: 2}}, reads_database=True)

    def test_allowlisted_migration_still_registered_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory), "seaql_migrations still lists",
                               db={"registered": {KEM_MIGRATION: 1}}, reads_database=True)

    def test_database_unavailable_or_failing_is_refused_without_leaking_the_url(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory), "database access is unavailable", dsn=False)
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory), "query failed", db_fail=True, reads_database=True)

    def test_missing_or_malformed_allowlist_is_refused(self):
        good = json.loads(allowlist_json((KEM_MIGRATION,)))
        entry = good["migrations"][0]
        for label, content in (("not json", b"{"), ("wrong schema", json.dumps({**good, "schema": 2}).encode()),
                               ("extra key", json.dumps({**good, "extra": 1}).encode()),
                               ("extra entry key", json.dumps({**good, "migrations": [{**entry, "extra": 1}]}).encode()),
                               ("bad sql identifier", json.dumps({**good, "migrations": [{**entry, "requires_no_rows": {
                                   "table": "encryption_network; DROP TABLE x", "column": "c"}}]}).encode()),
                               ("duplicate name", json.dumps({**good, "migrations": [entry, entry]}).encode()),
                               ("bad name", json.dumps({**good, "migrations": [{**entry, "name": "x' OR '1'='1"}]}).encode())):
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.assertRefused(build_guard_repo(directory), "allowlist", allowlist=content)
        with self.subTest("missing file"), tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory), "allowlist is missing", drop_allowlist=True)

    @staticmethod
    def load_guard():
        import importlib.util
        spec = importlib.util.spec_from_file_location("rollback_migration_guard", GUARD_SCRIPT)
        guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(guard)
        return guard

    @staticmethod
    def allowlist_with(names, preconditions):
        """An allowlist of `names` whose `requires_no_rows` is replaced where `preconditions` has the name."""
        data = json.loads(allowlist_json(names))
        for entry in data["migrations"]:
            entry["requires_no_rows"] = preconditions.get(entry["name"], entry["requires_no_rows"])
        return json.dumps(data).encode()

    def test_null_precondition_is_accepted_once_the_migration_row_is_gone(self):
        listed = self.allowlist_with((KEM_MIGRATION,), {KEM_MIGRATION: None})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "allowlist.json"; path.write_bytes(listed)
            self.assertIsNone(self.load_guard().load_allowlist(path)[KEM_MIGRATION]["requires_no_rows"])
        for database in (True, False):
            with self.subTest(database=database), tempfile.TemporaryDirectory() as directory:
                # The precondition count would refuse if it were asked for.
                result, events = self.guard(build_guard_repo(directory), allowlist=listed, database=database,
                                            db={"precondition": {KEM_MIGRATION: 2}})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(events, ["db-read"] if database else [])

    def test_null_precondition_reads_only_seaql_migrations(self):
        from unittest import mock
        guard = self.load_guard()
        entry = {**json.loads(allowlist_json((KEM_MIGRATION,)))["migrations"][0], "requires_no_rows": None}
        answer = subprocess.CompletedProcess([], 0, stdout=f"registered|{KEM_MIGRATION}|0\n", stderr="")
        with mock.patch.dict(guard.os.environ, {"ROLLBACK_DATABASE_URL": "postgres://db.invalid/prod"}), \
                mock.patch.object(guard.subprocess, "run", return_value=answer) as run:
            guard.check_database([entry])
        self.assertEqual(re.findall(r"\bFROM\s+(\S+)", run.call_args.kwargs["input"]), ["seaql_migrations"])

    def test_null_precondition_still_refuses_while_the_migration_is_registered(self):
        listed = self.allowlist_with((KEM_MIGRATION,), {KEM_MIGRATION: None})
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory), "seaql_migrations still lists", allowlist=listed,
                               db={"registered": {KEM_MIGRATION: 1}}, reads_database=True)

    def test_null_precondition_leaves_the_other_migrations_preconditions_in_force(self):
        names = (KEM_MIGRATION, OTHER_MIGRATION)
        listed = self.allowlist_with(names, {OTHER_MIGRATION: None})
        with tempfile.TemporaryDirectory() as directory:
            self.assertRefused(build_guard_repo(directory, added=names), f"precondition for {KEM_MIGRATION} does not hold",
                               allowlist=listed, db={"precondition": {KEM_MIGRATION: 1}}, reads_database=True)

    def test_missing_or_malformed_precondition_is_refused(self):
        good = json.loads(allowlist_json((KEM_MIGRATION,)))
        entry = good["migrations"][0]
        contents = [("missing key", {key: value for key, value in entry.items() if key != "requires_no_rows"})]
        for value in ("", "null", {}, [], [None], False, True, 0, 1, {"table": "encryption_network"}, {"column": "c"},
                      {"table": None, "column": None}, {"table": "encryption_network", "column": None},
                      {"table": "", "column": ""}, {"table": "encryption_network", "column": "c", "extra": "x"}):
            contents.append((json.dumps(value), {**entry, "requires_no_rows": value}))
        for label, changed in contents:
            with self.subTest(label), tempfile.TemporaryDirectory() as directory:
                self.assertRefused(build_guard_repo(directory), "allowlist is malformed",
                                   allowlist=json.dumps({**good, "migrations": [changed]}).encode())

    def test_unknown_or_malformed_revisions_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, target, running, listed = build_guard_repo(directory)
            self.assertRefused((repo, "HEAD~1", running, listed), "full commit hashes")
            self.assertRefused((repo, target, "d" * 40, listed), "git could not compare")

    def test_the_committed_allowlist_matches_the_migration_sources_it_vouches_for(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rollback_migration_guard", GUARD_SCRIPT)
        guard = importlib.util.module_from_spec(spec); spec.loader.exec_module(guard)
        entries = guard.load_allowlist(ROOT / "ops/rollback/additive-migrations.json")
        self.assertIn(KEM_MIGRATION, entries)
        registry = (ROOT / MIGRATIONS_DIR / "mod.rs").read_text()
        for name, entry in entries.items():
            source = (ROOT / MIGRATIONS_DIR / f"{name}.rs").read_bytes()
            self.assertEqual(hashlib.sha256(source).hexdigest(), entry["sha256"],
                             f"{name} changed: re-review it and update ops/rollback/additive-migrations.json")
            self.assertIn(f"fn {entry['proof_test']}(", source.decode(), f"{name}: proof test is missing")
            self.assertIn(f"Box::new({name}::Migration),", registry)


# Phala, GHCR and the live node as the ancestry guard sees them; every call to the node is recorded and fails.
RUNNING_STUB = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
name, args = Path(sys.argv[0]).name, sys.argv[1:]
if name == 'phala':
    assert args == ['cvms', 'get', 'tinycloud-node', '--json']
    if os.environ['PHALA_ANSWER'] == 'fail': sys.exit(1)
    print(os.environ['PHALA_ANSWER'])
elif name == 'docker':
    if args[0] == 'image': print(os.environ['IMAGE_REVISION'])
elif name == 'curl':
    Path(os.environ['CURL_CALLED']).touch(); sys.exit(7)
'''


class LowestRollbackVersionTests(unittest.TestCase):
    """scripts/ci/lowest-rollback-version.py against real git history."""
    VALUE = "ops/rollback/lowest-version.json"

    def running_revision(self, answer, image_revision):
        """Run the workflow's own ancestry guard in self.repo; return (exit code, output, RUNNING_REVISION, node called)."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("phala", "docker", "curl", "sleep"):
                (root / name).write_text(RUNNING_STUB); (root / name).chmod(0o700)
            (self.repo / "scripts/ci").mkdir(parents=True, exist_ok=True)
            for name in ("phala-cvm-json.sh", "resolve-running-revision.sh"):
                shutil.copy(ROOT / "scripts/ci" / name, self.repo / "scripts/ci" / name)
            (root / "env").touch()
            env = {"PATH": f"{root}:/usr/bin:/bin", "GITHUB_ENV": str(root / "env"), "GITHUB_SHA": self.git("rev-parse", "HEAD"),
                   "ALLOW_NON_DESCENDANT": "false", "PHALA_ANSWER": answer, "IMAGE_REVISION": image_revision,
                   "CURL_CALLED": str(root / "called"), "TMPDIR": directory}
            result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", shell_for_step("Guard production ancestry")],
                                    cwd=self.repo, env=env, capture_output=True, text=True)
            exported = dict(line.split("=", 1) for line in (root / "env").read_text().splitlines())
            return result.returncode, result.stdout + result.stderr, exported.get("RUNNING_REVISION"), (root / "called").exists()

    def test_the_running_release_is_read_from_phala_while_the_node_is_down(self):
        running = self.commit(lowest_json("1.26.47"))
        self.commit(lowest_json("1.26.60"))
        image = "ghcr.io/tinycloudlabs/tinycloud-node@sha256:" + "b" * 64
        answer = json.dumps({"os": {}, "status": "stopped", "compose_file": {"docker_compose_file": f"services:\n  n:\n    image: {image}\n"}})
        code, output, revision, called = self.running_revision(answer, running)
        self.assertEqual((code, revision, called), (0, running, False), output)
        self.check(True, "is not below 1.26.47", "rollback", "1.26.50", revision)
        self.check(False, "Rollback stopped: 1.26.46 is below 1.26.47", "rollback", "1.26.46", revision)

    def test_nothing_is_deployed_when_phala_does_not_answer(self):
        running = self.commit(lowest_json("1.26.47"))
        for answer in ("fail", "", "<html>busy</html>", '{"error": "unavailable"}'):
            with self.subTest(answer):
                code, output, revision, called = self.running_revision(answer, running)
                self.assertEqual((code, revision, called), (1, None, False), output)
                self.assertIn("Nothing was deployed; every deploy goes through Phala, so dispatch again once its API answers", output)

    def setUp(self):
        directory = tempfile.TemporaryDirectory(); self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.git("init", "-q")
        (self.repo / "tinycloud-node-server").mkdir(); (self.repo / "ops/rollback").mkdir(parents=True)

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                               "-C", str(self.repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, content, crate="1.26.63", *, link=False):
        path = self.repo / self.VALUE
        path.unlink(missing_ok=True)
        if link: path.symlink_to("elsewhere.json")
        elif content is not None: path.write_bytes(content if isinstance(content, bytes) else content.encode())
        (self.repo / "tinycloud-node-server/Cargo.toml").write_text(f'[package]\nname = "tinycloud-node"\nversion = "{crate}"\n')
        self.git("add", "-A"); self.git("commit", "-q", "--allow-empty", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def check(self, ok, message, *args):
        result = subprocess.run([sys.executable, str(LOWEST_SCRIPT), *args], cwd=self.repo, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stderr), (0 if ok else 1, ""), result.stdout)
        self.assertIn(message, result.stdout)
        self.assertEqual(len(result.stdout.splitlines()), 1)

    def test_versions_compare_numerically(self):
        running = self.commit(lowest_json("1.26.47"))
        for target, ok in (("1.26.47", True), ("1.26.100", True), ("1.100.0", True), ("2.0.0", True),
                           ("1.26.46", False), ("1.26.9", False), ("1.9.99", False), ("0.99.99", False)):
            with self.subTest(target):
                self.check(ok, "is not below 1.26.47" if ok else f"Rollback stopped: {target} is below 1.26.47", "rollback", target, running)

    def test_the_value_comes_from_the_running_revision_not_the_checkout(self):
        without = self.commit(None)
        running = self.commit(lowest_json("1.26.47"))
        self.commit(lowest_json("1.26.60"))
        self.check(True, "sets no lowest version", "rollback", "1.0.0", without)
        self.check(True, "is not below 1.26.47", "rollback", "1.26.50", running)

    def test_odd_files_versions_and_revisions_are_refused(self):
        for content in ("", "{", "[]", "null", b"\xff", lowest_json("1.26.47", schema=2), lowest_json("1.26.47", schema=True),
                        lowest_json("1.26.47", extra=1), lowest_json("1.26.47", reason=""), lowest_json("1.26.47", reason="two\nlines"),
                        json.dumps({"schema": 1, "lowest_version": "1.26.47"}),
                        lowest_json("1.26.60").replace("{", '{"lowest_version": "1.26.47", '),
                        lowest_json("1.26.47").replace("{", '{"lowest_version": "1.26.47", '),
                        *(lowest_json(version) for version in ("1.26", "v1.26.47", "1.26.47-rc1", "1.26.047", " 1.26.47", "1.26.47\n",
                                                               "1.26.\u0664\u0667", "", None, 1.26, ["1.26.47"]))):
            with self.subTest(content=content):
                self.check(False, "::error::", "rollback", "1.26.62", self.commit(content))
        self.check(False, "not a regular file", "rollback", "1.26.62", self.commit(None, link=True))
        running = self.commit(lowest_json("1.26.47"))
        for target in ("1.26", "v1.26.62", "", "1.26.62-dstack"):
            with self.subTest(target=target):
                self.check(False, "not of the form X.Y.Z", "rollback", target, running)
        for revision, message in (("", "not known"), ("HEAD", "not known"), (running[:12], "not known"), ("f" * 40, "git could not read")):
            with self.subTest(revision=revision):
                self.check(False, message, "rollback", "1.26.62", revision)

    def test_every_refused_rollback_says_that_nothing_was_deployed_and_the_way_on(self):
        for name, running, way_on in (("below", self.commit(lowest_json("1.26.63")), "deploy a newer release instead"),
                                      ("broken file", self.commit("{"), "deploy a newer release instead"),
                                      ("unknown", "", "dispatch again without allow_non_descendant")):
            with self.subTest(name):
                self.check(False, f"Nothing was deployed; {way_on}", "rollback", "1.26.62", running)

    def test_every_entry_of_a_merge_queue_group_is_checked(self):
        def group(*values):
            base = self.commit(lowest_json("1.26.47"))
            return base, [self.commit(None if value is None else lowest_json(value)) for value in values]
        for name, values, bad, message in (
                ("only raised", ("1.26.47", "1.26.50", "1.26.63"), None, "the lowest version is 1.26.63"),
                ("lowered, then untouched", ("1.26.40", "1.26.40", "1.26.40"), 0, "must not go down from 1.26.47 to 1.26.40"),
                ("raised, lowered, raised again", ("1.26.60", "1.26.50", "1.26.61"), 1, "must not go down from 1.26.60 to 1.26.50"),
                ("removed, then restored", (None, "1.26.47"), 0, "must not be removed"),
                ("too high, then corrected", ("1.26.64", "1.26.64", "1.26.63"), 0, "above the version being released")):
            with self.subTest(name):
                base, entries = group(*values)
                self.check(bad is None, message if bad is None else f"commit {entries[bad][:12]}: ", "change", base, entries[-1])
                if bad is not None: self.check(False, message, "change", base, entries[-1])
        base, entries = group("1.26.50")
        self.check(False, "git could not read", "change", entries[0], base)

    def test_a_change_only_raises_the_value_and_not_above_the_crate_version(self):
        for name, before, after, ok, message in (
                ("first value", None, "1.26.47", True, "lowest version is 1.26.47"),
                ("never set", None, None, True, "no lowest version"),
                ("unchanged", "1.26.47", "1.26.47", True, "lowest version is 1.26.47"),
                ("raised", "1.26.9", "1.26.47", True, "lowest version is 1.26.47"),
                ("raised to the release", "1.26.47", "1.26.63", True, "lowest version is 1.26.63"),
                ("above the release", "1.26.47", "1.26.64", False, "above the version being released, 1.26.63"),
                ("first value above the release", None, "1.27.0", False, "above the version being released, 1.26.63"),
                ("lowered", "1.26.47", "1.26.9", False, "must not go down from 1.26.47 to 1.26.9"),
                ("removed", "1.26.47", None, False, "must not be removed")):
            with self.subTest(name):
                base, head = (self.commit(None if value is None else lowest_json(value)) for value in (before, after))
                self.check(ok, message, "change", base, head)
        base = self.commit(lowest_json("1.26.47"))
        self.check(False, "malformed", "change", base, self.commit(lowest_json("1.26.47", reason=1)))
        base = self.commit(lowest_json("1.26.47"))
        self.check(False, "not a full commit hash", "change", base, "HEAD")
        self.check(False, "not of the form X.Y.Z", "change", base, self.commit(lowest_json("1.26.47"), crate="next"))


# The real sync.mjs from the workflow, run by node against a fake @phala/cloud whose CVM state is a JSON file.
SYNC_JS = textwrap.dedent(SOURCE.split("cat > \"$RUNNER_TEMP/phala-env-sync/sync.mjs\" <<'JS'\n", 1)[1]
                          .split("\n          JS\n", 1)[0])
FAKE_PHALA = r'''
import { readFileSync, writeFileSync } from "node:fs";
const load = () => JSON.parse(readFileSync(process.env.FAKE_STATE, "utf8"));
const save = (state) => writeFileSync(process.env.FAKE_STATE, JSON.stringify(state));
export const createClient = () => ({});
export const parseEnvVars = (source) => source.split("\n").filter(Boolean)
  .map((line) => ({ key: line.slice(0, line.indexOf("=")), value: line.slice(line.indexOf("=") + 1) }));
export const encryptEnvVars = async () => "ciphertext";
export const getCvmComposeFile = async () => ({ allowed_envs: load().allowed });
export const getCvmInfo = async () => {
  const state = load(); const status = state.cycle.shift() ?? "running"; save(state);
  return { status, progress: null, encrypted_env_pubkey: "ab".repeat(32) };
};
export const updateCvmEnvs = async (_client, body) => {
  const state = load(); state.patches.push(body.env_keys); state.allowed = body.env_keys; state.cycle = ["restarting"];
  save(state); return { status: "in_progress", correlation_id: "synthetic" };
};
'''


class EnvSyncTests(unittest.TestCase):
    SEALED = ["DATABASE_URL", "BETTERSTACK_SOURCE_TOKEN", "NAMED_KEYS_V1"]

    def sync(self, allowed, sealed=SEALED, check=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            module = root / "node_modules/@phala/cloud"; module.mkdir(parents=True)
            (module / "package.json").write_text('{"name": "@phala/cloud", "type": "module", "main": "index.js"}')
            (module / "index.js").write_text(FAKE_PHALA)
            (root / "sync.mjs").write_text(SYNC_JS)
            (root / ".phala-prod.env").write_text("".join(f"{name}=value-{name}\n" for name in sealed))
            state = root / "state.json"; state.write_text(json.dumps({"allowed": allowed, "patches": [], "cycle": []}))
            result = subprocess.run(["node", "sync.mjs"] + (["--check"] if check else []), cwd=root, capture_output=True, text=True,
                                    env={"PATH": "/usr/bin:/bin:" + str(Path(shutil.which("node")).parent),
                                         "PHALA_CLOUD_API_KEY": "synthetic", "FAKE_STATE": str(state)})
            return result.returncode, result.stdout + result.stderr, json.loads(state.read_text())

    def test_retired_ssh_keys_name_may_be_absent_before_deploy_but_is_never_patched_away(self):
        # TC-3838: the live CVM still allows DSTACK_AUTHORIZED_KEYS, which the sealed file no longer has.
        live = self.SEALED + ["DSTACK_AUTHORIZED_KEYS"]
        code, logs, state = self.sync(live, check=True)
        self.assertEqual(code, 0, logs)
        self.assertEqual(state["patches"], [])
        # After deploy, `phala deploy -e` should have dropped it under the compose-hash and KMS
        # checks. If it is still allowed, sync stops for a human; it never PATCHes it away.
        code, logs, state = self.sync(live)
        self.assertEqual(code, 1, logs)
        self.assertIn("::error::allowed_envs synchronization failed during post-deploy check: a retired name is still allowed;", logs)
        self.assertEqual(state["patches"], [])
        self.assertIn("DSTACK_AUTHORIZED_KEYS", state["allowed"])
        # Once the deploy dropped it, sync needs no PATCH.
        code, logs, state = self.sync(self.SEALED)
        self.assertEqual((code, state["patches"]), (0, []), logs)

    def test_a_missing_non_retired_name_is_still_patched_in(self):
        # TC-959 behaviour unchanged: a sealed name the deploy did not register is added by PATCH.
        code, logs, state = self.sync(self.SEALED[:-1])
        self.assertEqual(code, 0, logs)
        self.assertEqual(state["patches"], [self.SEALED])
        self.assertEqual(sorted(state["allowed"]), sorted(self.SEALED))

    def test_any_other_missing_name_or_a_retired_name_in_the_file_fails_closed(self):
        for allowed, sealed in ((self.SEALED + ["NODE_STATS_READ_TOKEN"], self.SEALED),
                                (self.SEALED + ["DSTACK_AUTHORIZED_KEYS"], self.SEALED + ["DSTACK_AUTHORIZED_KEYS"])):
            for check in (True, False):
                with self.subTest(allowed=allowed, sealed=sealed, check=check):
                    code, logs, state = self.sync(allowed, sealed, check)
                    self.assertEqual(code, 1)
                    self.assertIn(GUARD_MESSAGE, logs)
                    self.assertEqual(state["patches"], [])


OS_FAKE_PHALA = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
state_path = Path(os.environ["OS_STATE"])
state = json.loads(state_path.read_text())
if args[:3] == ["cvms", "get", "tinycloud-node"]:
    resp = state["gets"].pop(0) if len(state["gets"]) > 1 else state["gets"][0]
    state_path.write_text(json.dumps(state))
    print(json.dumps(resp))
elif args[:2] == ["api", "-X"] and args[2] == "PATCH" and args[3] == "/cvms/tinycloud-node/os-image":
    state["patches"].append(args)
    state_path.write_text(json.dumps(state))
    if os.environ.get("PATCH_FAIL") == "true":
        print("provider error", file=sys.stderr)
        sys.exit(1)
else:
    raise SystemExit(f"Unexpected phala args: {args}")
'''


class SwitchOsTests(unittest.TestCase):
    OS_BEFORE_STEP = "Require a permitted OS image on the CVM"
    MOVE_STEP = "Move the CVM to the pinned OS image"
    OS_AFTER_STEP = "Verify the OS image after deploy"

    def run_os_step(self, step_name, gets, inputs=None, patch_fail=False, switch_from=True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binaries = root / "bin"; binaries.mkdir()
            phala = binaries / "phala"; phala.write_text(OS_FAKE_PHALA); phala.chmod(0o700)
            sleep = binaries / "sleep"; sleep.write_text("#!/bin/sh\nexit 0\n"); sleep.chmod(0o700)
            (root / "scripts/ci").mkdir(parents=True)
            for script in ("phala-cvm-json.sh", "phala-os-guard.sh", "phala-dev-os-allowlist.txt"):
                (root / "scripts/ci" / script).write_bytes((ROOT / "scripts/ci" / script).read_bytes())
            state = root / "os_state.json"
            state.write_text(json.dumps({"gets": gets, "patches": []}))
            output = root / "output"
            env = {
                "PATH": str(binaries) + ":/usr/bin:/bin",
                "TMPDIR": directory,
                "GITHUB_OUTPUT": str(output),
                "PHALA_CLOUD_API_KEY": "synthetic",
                "PHALA_READ_PAUSE": "0",
                "PHALA_OS_IMAGE": PHALA_OS_IMAGE,
                "PHALA_OS_IMAGE_HASH": PHALA_OS_IMAGE_HASH,
                "OS_STATE": str(state),
                "PATCH_FAIL": "true" if patch_fail else "false",
                **input_env_for_step(step_name, inputs or {}),
            }
            if switch_from:
                env["PHALA_OS_SWITCH_FROM"] = PHALA_OS_SWITCH_FROM
                env["PHALA_OS_SWITCH_FROM_HASH"] = PHALA_OS_SWITCH_FROM_HASH
            result = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-c", shell_for_step(step_name)],
                                    cwd=root, env=env, capture_output=True, text=True)
            outputs = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
            return result.returncode, result.stdout + result.stderr, outputs, json.loads(state.read_text())

    def cvm(self, is_dev, name, image_hash, status="running", in_progress=None):
        payload = {"name": "tinycloud-node", "status": status, "os": {"is_dev": is_dev, "name": name, "os_image_hash": image_hash}}
        if in_progress is not None:
            payload["in_progress"] = in_progress
        return payload

    def test_switch_os_image_from_0515_moves_to_066_and_skips_when_already_on_066(self):
        cvm_0515 = self.cvm(False, PHALA_OS_SWITCH_FROM, PHALA_OS_SWITCH_FROM_HASH)
        cvm_066 = self.cvm(False, PHALA_OS_IMAGE, PHALA_OS_IMAGE_HASH, in_progress=False)
        code, logs, outputs, _ = self.run_os_step(self.OS_BEFORE_STEP, [cvm_0515], {"switch_os_image": "true"})
        self.assertEqual((code, outputs.get("switch")), (0, "true"), logs)
        self.assertTrue(step_enabled(self.MOVE_STEP, {"job.success": True, "steps.deploy.outcome": "success", "steps.os_before.outputs.switch": "true"}))
        self.assertFalse(step_enabled(self.MOVE_STEP, {"job.success": True, "steps.deploy.outcome": "failure", "steps.os_before.outputs.switch": "true"}))
        code, logs, _, state = self.run_os_step(self.MOVE_STEP, [cvm_0515, cvm_066])
        self.assertEqual(code, 0, logs)
        self.assertEqual(len(state["patches"]), 1)
        self.assertIn(f"os_image_name={PHALA_OS_IMAGE}", state["patches"][0])
        code, logs, _, _ = self.run_os_step(self.OS_AFTER_STEP, [cvm_066], switch_from=False)
        self.assertEqual(code, 0, logs)

        code, logs, outputs, _ = self.run_os_step(self.OS_BEFORE_STEP, [cvm_066], {"switch_os_image": "true"})
        self.assertEqual((code, outputs.get("switch", "")), (0, ""), logs)
        self.assertFalse(step_enabled(self.MOVE_STEP, {"job.success": True, "steps.deploy.outcome": "success", "steps.os_before.outputs.switch": ""}))

    def test_normal_deploy_and_rollback_accept_0515_with_switch_from_and_require_066_without_it(self):
        cvm_0515 = self.cvm(False, PHALA_OS_SWITCH_FROM, PHALA_OS_SWITCH_FROM_HASH)
        cvm_066 = self.cvm(False, PHALA_OS_IMAGE, PHALA_OS_IMAGE_HASH)
        self.assertTrue(step_enabled(self.OS_AFTER_STEP, {"job.success": True, "steps.deploy.outputs.cvm_mutation_attempted": "true"}))
        self.assertFalse(step_enabled(self.OS_AFTER_STEP, {"job.success": True, "steps.deploy.outputs.cvm_mutation_attempted": ""}))

        # While PHALA_OS_SWITCH_FROM is configured, normal deploys and rollbacks accept both 0.5.15 and 0.6.6.
        for label, inputs in (
            ("normal deploy", {"switch_os_image": "false"}),
            ("rollback release", {"switch_os_image": "false", "rollback_release": "true"}),
            ("rollback pre-N0", {"switch_os_image": "false", "rollback_pre_n0": "true"}),
        ):
            for cvm_label, cvm in (("0.5.15", cvm_0515), ("0.6.6", cvm_066)):
                with self.subTest(f"{label} on {cvm_label}"):
                    code, logs, outputs, _ = self.run_os_step(self.OS_BEFORE_STEP, [cvm], inputs, switch_from=True)
                    self.assertEqual((code, outputs.get("switch", "")), (0, ""), logs)
                    code, logs, _, _ = self.run_os_step(self.OS_AFTER_STEP, [cvm], switch_from=True)
                    self.assertEqual(code, 0, logs)

        # Wrong hash, wrong OS name, or is_dev == true still fail closed even when SWITCH_FROM is set.
        for label, bad_cvm in (
            ("wrong 0.5.15 hash", self.cvm(False, PHALA_OS_SWITCH_FROM, "d" * 64)),
            ("wrong OS name", self.cvm(False, "dstack-0.5.14", PHALA_OS_SWITCH_FROM_HASH)),
            ("is_dev true on 0.5.15", self.cvm(True, PHALA_OS_SWITCH_FROM, PHALA_OS_SWITCH_FROM_HASH)),
        ):
            with self.subTest(label):
                code, logs, outputs, _ = self.run_os_step(self.OS_BEFORE_STEP, [bad_cvm], {"switch_os_image": "false"}, switch_from=True)
                self.assertEqual((code, outputs), (1, {}), logs)
                code, logs, _, _ = self.run_os_step(self.OS_AFTER_STEP, [bad_cvm], switch_from=True)
                self.assertEqual(code, 1, logs)

        # Once PHALA_OS_SWITCH_FROM is removed after cutover, 0.5.15 fails closed and 0.6.6 is strictly required.
        for step_name, inputs in (
            (self.OS_BEFORE_STEP, {"switch_os_image": "false"}),
            (self.OS_BEFORE_STEP, {"switch_os_image": "true"}),
            (self.OS_AFTER_STEP, {}),
        ):
            with self.subTest(f"unset switch_from refuses 0.5.15 in {step_name} {inputs}"):
                code, logs, outputs, _ = self.run_os_step(step_name, [cvm_0515], inputs, switch_from=False)
                self.assertEqual((code, outputs), (1, {}), logs)
        code, logs, outputs, _ = self.run_os_step(self.OS_BEFORE_STEP, [cvm_066], {"switch_os_image": "false"}, switch_from=False)
        self.assertEqual((code, outputs.get("switch", "")), (0, ""), logs)
        code, logs, _, _ = self.run_os_step(self.OS_AFTER_STEP, [cvm_066], switch_from=False)
        self.assertEqual(code, 0, logs)

    def test_switch_os_image_refuses_wrong_os_dev_os_or_rollback_and_move_fails_closed(self):
        cvm_0515 = self.cvm(False, PHALA_OS_SWITCH_FROM, PHALA_OS_SWITCH_FROM_HASH)
        for label, gets, inputs in (
            ("dev 0.5.15 refused by empty allowlist", [self.cvm(True, "dstack-dev-0.5.15", "432b8a1e82ec8a90b3d30bb201e5d20a8bc5c05b69f1d8ba13687232dda5aebd")], {"switch_os_image": "true"}),
            ("switch with rollback_pre_n0 refused", [cvm_0515], {"switch_os_image": "true", "rollback_pre_n0": "true"}),
            ("switch with rollback_release refused", [cvm_0515], {"switch_os_image": "true", "rollback_release": "true"}),
        ):
            with self.subTest(label):
                code, logs, outputs, _ = self.run_os_step(self.OS_BEFORE_STEP, gets, inputs)
                self.assertEqual((code, outputs), (1, {}), logs)

        code, logs, _, _ = self.run_os_step(self.MOVE_STEP, [cvm_0515], patch_fail=True)
        self.assertEqual(code, 1, logs)
        for bad_poll in (
            self.cvm(False, PHALA_OS_IMAGE, PHALA_OS_IMAGE_HASH, status="updating"),
            self.cvm(True, PHALA_OS_IMAGE, PHALA_OS_IMAGE_HASH, status="running", in_progress=False),
            self.cvm(False, PHALA_OS_IMAGE, PHALA_OS_IMAGE_HASH, status="running", in_progress=True),
        ):
            with self.subTest(f"poll refuses {bad_poll}"):
                code, logs, _, _ = self.run_os_step(self.MOVE_STEP, [bad_poll])
                self.assertEqual(code, 1, logs)


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(resultclass=SafeResult, verbosity=2))
