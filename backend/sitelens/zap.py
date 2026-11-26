import hashlib
import json
import re
import secrets
import subprocess
import time
from contextlib import contextmanager
from urllib.parse import urlencode

from .catalog import ENGINE, REGISTRY, RULES
from .har import ENTRY_HEADER
from .settings import DATA, SCAN_SECONDS, ZAP_IMAGE

PORT = 8090
STARTUP_SECONDS = 240
OWNER = hashlib.sha256(str(DATA).encode()).hexdigest()[:20]
CONTAINER = "sitelens-zap-" + OWNER
HAR_PATH = "/tmp/sitelens.har"
ALERT_PAGE = ENGINE["limits"]["pageSize"]
SEVERITIES = {"informational", "low", "medium", "high"}
CONFIDENCES = {"false positive", "low", "medium", "high", "confirmed"}
MAX_ALERTS = 100_000


class EngineError(RuntimeError):
    pass


class ScanCancelled(RuntimeError):
    pass


def docker(args, *, data=None, timeout=30, required=True, guard=None):
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    try:
        if guard is None:
            proc = subprocess.run(["docker", *args], input=data, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=timeout, creationflags=flags)
        else:
            end = time.monotonic() + timeout
            with subprocess.Popen(["docker", *args], stdin=subprocess.PIPE if data is not None else None,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=flags) as child:
                try:
                    while True:
                        guard()
                        remaining = end - time.monotonic()
                        if remaining <= 0:
                            raise EngineError("DOCKER_COMMAND_TIMEOUT")
                        try:
                            output, _ = child.communicate(data, timeout=min(0.5, remaining))
                            break
                        except subprocess.TimeoutExpired:
                            data = None
                finally:
                    if child.poll() is None:
                        child.kill()
                proc = subprocess.CompletedProcess(args, child.returncode, output)
    except (OSError, subprocess.TimeoutExpired):
        raise EngineError("DOCKER_UNAVAILABLE") from None
    if required and proc.returncode:
        raise EngineError("DOCKER_COMMAND_FAILED")
    return proc


def resolve_image():
    proc = docker(["image", "inspect", "--format", "{{.Id}}", ZAP_IMAGE], timeout=5)
    image_id = proc.stdout.decode().strip()
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", image_id):
        raise EngineError("ENGINE_IMAGE_INVALID")
    return image_id


def remove_previous():
    proc = docker(["ps", "-aq", "--filter", f"name=^/{CONTAINER}$"], timeout=8)
    if proc.stdout.strip():
        labels = json.loads(docker(['inspect', '--format', '{{json .Config.Labels}}', CONTAINER]).stdout) or {}
        if labels.get('sitelens.owner') != OWNER or labels.get('sitelens.component') != 'zap':
            raise EngineError('ZAP_CONTAINER_OWNERSHIP_UNVERIFIED')
        docker(["rm", "-f", CONTAINER], timeout=15)


class ZapApi:
    def __init__(self, request, guard, har_path=HAR_PATH):
        self.request = request
        self.guard = guard
        self.har_path = har_path

    def call(self, path, **params):
        self.guard()
        try:
            result = json.loads(self.request(path, params))
        except (ValueError, UnicodeError, RecursionError):
            raise EngineError("ZAP_INVALID_RESPONSE") from None
        if not isinstance(result, dict) or "code" in result:
            raise EngineError("ZAP_API_ERROR")
        return result

    def action(self, path, **params):
        if self.call(path, **params).get("Result") != "OK":
            raise EngineError("ZAP_API_ERROR")

    def configure(self):
        if self.call("core/view/version").get("version") != ENGINE["core"]["version"]:
            raise EngineError("ZAP_VERSION_MISMATCH")
        addons = self.call("autoupdate/view/installedAddons").get("installedAddons", [])
        if {addon["id"]: addon["version"] for addon in addons} != {
            addon: spec["version"] for addon, spec in ENGINE["addons"].items()
        }:
            raise EngineError("ZAP_ADDON_MISMATCH")
        self.action("pscan/action/disableAllScanners")
        self.action("pscan/action/enableScanners", ids=",".join(RULES))
        for rule in RULES:
            self.action("pscan/action/setScannerAlertThreshold", id=rule, alertThreshold=REGISTRY["threshold"])
        self.action("pscan/action/setMaxAlertsPerRule", maxAlerts=ENGINE["limits"]["alertsPerRule"])
        scanners = self.call("pscan/view/scanners").get("scanners", [])
        enabled = {rule["id"]: rule["alertThreshold"] for rule in scanners if str(rule["enabled"]).lower() == "true"}
        if enabled != {rule: REGISTRY["threshold"] for rule in RULES}:
            raise EngineError("ZAP_RULE_CONFIGURATION")

    def wait_for_passive(self):
        settled = False
        while True:
            empty = (self.call("pscan/view/recordsToScan").get("recordsToScan") == "0"
                     and self.call("pscan/view/currentTasks").get("currentTasks") == [])
            if empty and settled:
                return
            settled = empty
            time.sleep(0.3)

    def messages(self, expected):
        # ZAP adds synthetic site-tree records alongside imported messages.
        count = int(self.call("core/view/numberOfMessages")["numberOfMessages"])
        if not 0 <= count <= len(expected) * 66:
            raise EngineError("ZAP_MESSAGE_COUNT")
        ids = {}
        indices = set()
        pattern = re.compile(rf"(?im)^{ENTRY_HEADER}:[ \t]*(\d+)[ \t]*\r?$")
        for start in range(0, count, 50):
            # ZAP starts a positive page offset at one, and treats zero as the first page.
            rows = self.call("core/view/messages", start=start + 1 if start else 0, count=50)["messages"]
            for row in rows:
                if str(row.get('type')) != '15':  # HistoryReference.TYPE_ZAP_USER
                    continue
                match = pattern.search(row["requestHeader"])
                if match:
                    index = int(match[1])
                    if index in expected and index not in indices:
                        ids[str(row["id"])] = index
                        indices.add(index)
        return ids

    def alerts(self, messages):
        count = int(self.call("alert/view/numberOfAlerts")["numberOfAlerts"])
        findings, seen = [], set()
        raw_ids = set()
        unlinked, unknown, out_of_profile = 0, 0, 0
        for start in range(0, min(count, MAX_ALERTS), ALERT_PAGE):
            alerts = self.call("alert/view/alerts", start=start + 1 if start else 0, count=ALERT_PAGE)["alerts"]
            for alert in alerts:
                raw_ids.add(str(alert["id"]))
                message_id = str(alert.get("messageId", ""))
                index = messages.get(message_id)
                rule_id = str(alert.get("pluginId", ""))
                if rule_id not in RULES:
                    out_of_profile += 1
                    continue
                if index is None:
                    unlinked += 1
                    continue
                variant = str(alert.get("alertRef", ""))
                if not re.fullmatch(rf"{rule_id}(?:-[0-9]{{1,6}})?", variant):
                    variant = "unknown"
                severity = str(alert.get("risk", "")).lower()
                if severity not in SEVERITIES:
                    unlinked += 1
                    continue
                confidence = str(alert.get("confidence", "")).lower()
                if confidence not in CONFIDENCES:
                    confidence = "unknown"
                parameter = str(alert.get("param", ""))
                tag = hashlib.sha256(parameter.encode()).hexdigest()[:12] if parameter else ""
                key = (index, rule_id, variant, tag)
                if key in seen:
                    continue
                seen.add(key)
                unknown += variant not in RULES[rule_id][1]
                evidence = str(alert.get("evidence") or "")
                matched_hash = hashlib.sha256(evidence.encode()).hexdigest() if evidence else None
                findings.append((index, rule_id, variant, severity, confidence, message_id, tag, matched_hash))
            if len(alerts) != min(ALERT_PAGE, count - start):
                return findings, unlinked, unknown, out_of_profile, True
        return findings, unlinked, unknown, out_of_profile, len(raw_ids) != count

    def scan(self, stage_input, expected, stage):
        stage("importing")
        stage_input()
        import_error = False
        try:
            self.action("exim/action/importHar", filePath=self.har_path, sendRequests="false", maxMessages=0)
        except EngineError:
            import_error = True
        stage("scanning")
        self.wait_for_passive()
        stage("collecting")
        messages = self.messages(expected)
        findings, unlinked, unknown, out_of_profile, pagination_incomplete = self.alerts(messages)
        coverage = {"imported": len(messages), "unlinked_alerts": unlinked, "unknown_variants": unknown,
                    "out_of_profile_alerts": out_of_profile, "import_error": import_error,
                    "pagination_incomplete": pagination_incomplete}
        return findings, coverage


@contextmanager
def container(image, guard):
    key = secrets.token_hex(24)
    remove_previous()
    try:
        guard()
        docker([
            "run", "--pull=never", "-d", "--rm", "--name", CONTAINER,
            '--label', 'sitelens.owner=' + OWNER, '--label', 'sitelens.component=zap',
            "--network", "none", "--hostname", "localhost", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--log-driver", "none",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=512m", "--pids-limit", "128",
            "--memory", "1536m", "--memory-swap", "1536m", "--cpus", "2",
            "-e", "HOME=/tmp", image, "-daemon", "-silent", "-host", "127.0.0.1",
            "-port", str(PORT), "-dir", "/tmp/zap", "-config", f"api.key={key}",
            "-config", "start.checkForUpdates=false", "-config", "start.checkAddonUpdates=false",
            "-config", "start.installAddonUpdates=false", "-config", "database.recoverylog=false",
            "-config", "stats.inMemoryEnabled=true",
            "-config", f"alert.systemicLimit={ENGINE['limits']['systemic']}",
            "-config", f"alert.maxInstances={ENGINE['limits']['reportInstances']}",
        ])
        host_config = json.loads(docker([
            "inspect", "--format", "{{json .HostConfig}}", CONTAINER,
        ]).stdout)
        if (host_config["NetworkMode"] != "none" or not host_config["ReadonlyRootfs"]
                or any(host_config.get(key) for key in ("Privileged", "PublishAllPorts", "PortBindings", "Binds", "Mounts"))
                or set(host_config.get("Tmpfs", {})) != {"/tmp"}):
            raise EngineError("ZAP_ISOLATION_REQUIRED")
        hashes = "".join(f"{a['sha256']}  /opt/zap/plugin/{a['file']}\n" for a in ENGINE["addons"].values())
        docker(["exec", "-i", CONTAINER, "sha256sum", "-c", "-"], data=hashes.encode())

        def request(path, params):
            suffix = ("?" + urlencode(params)) if params else ""
            timeout = 90 if path == "exim/action/importHar" else 25
            proc = docker(["exec", CONTAINER, "curl", "--silent", "--show-error", "--fail",
                           "--noproxy", "*", "--max-time", str(timeout),
                           "-H", f"X-ZAP-API-Key: {key}", f"http://127.0.0.1:{PORT}/JSON/{path}/{suffix}"],
                          timeout=timeout + 3, required=False, guard=guard)
            if proc.returncode:
                raise EngineError("ZAP_API_UNAVAILABLE")
            return proc.stdout

        api = ZapApi(request, guard)
        startup = time.monotonic() + STARTUP_SECONDS
        while True:
            try:
                api.call("core/view/version")
                break
            except EngineError as exc:
                if str(exc) != "ZAP_API_UNAVAILABLE" or time.monotonic() >= startup:
                    raise
                time.sleep(2)
        api.configure()

        def stage_har(analysis):
            guard()
            docker(["exec", "-i", CONTAINER, "sh", "-c", f"umask 077; cat > {HAR_PATH}"],
                   data=analysis, timeout=40, guard=guard)
        yield api, stage_har
    finally:
        remove_previous()


def deadline_guard(is_cancelled):
    deadline = time.monotonic() + SCAN_SECONDS

    def guard():
        if is_cancelled():
            raise ScanCancelled
        if time.monotonic() >= deadline:
            raise EngineError("SCAN_TIMEOUT")
    return guard
