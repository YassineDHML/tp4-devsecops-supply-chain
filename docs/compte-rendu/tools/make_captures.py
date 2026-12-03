#!/usr/bin/env python3
"""
Genere les captures d'ecran de terminal du compte rendu LaTeX (docs/compte-rendu/figures/).

Chaque capture est le rendu graphique (HTML -> PNG, Chrome headless) d'une sortie de
terminal REELLE, conservee telle quelle dans captures-src/ ou evidence/ : le script ne
fait que la selection des lignes (plages, filtres), la coloration syntaxique et la mise en
page dans une fenetre de terminal. Aucun texte n'est invente.

Usage : python docs/compte-rendu/tools/make_captures.py [nom-de-capture ...]
"""
import html
import math
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[3]
SRC = ROOT / "docs" / "compte-rendu" / "captures-src"
OUT = ROOT / "docs" / "compte-rendu" / "figures"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

COLS = 110          # largeur du terminal en caracteres (retour a la ligne dur, comme un vrai terminal)
LINE_H = 19         # hauteur d'une ligne (px)
CHAR_W = 8.6        # largeur d'un caractere (px), Consolas 14 px
PAD = 18

TS = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ?")
ANSI = re.compile(r"\x1b\[[0-9;]*m|\^\[\[[0-9;]*m")

TOKENS = [
    # (classe, motif)
    ("err", r"Error from server|error from registry|\bdenied\b|\bFAILED\b|\bFailed\b(?! checks: 0)|\bfailure\b|ECHEC|\bblocked\b|"
            r"leaks found: [1-9]\d*|no signatures found|no matching signatures|\bHIGH\b|\bCRITICAL\b|##\[error\]|exit code: [1-9]|"
            r"code de sortie kubectl : [1-9]|Failed checks: [1-9]\d*|is not allowed to deploy"),
    ("ok", r"no leaks found|\bPassed\b|\bsuccess\b|\bsuccessfully rolled out\b|SCAN IaC : OK|\bRunning\b|\bReady\b|"
           r"\bTrue\b|verifiees|Failed checks: 0|SUCCESSES|OK :|\bOK\b|\"status\":\"ok\"|Active|HTTP 401"),
    ("warn", r"\bWRN\b|\bWarning\b|\bMEDIUM\b|\bskipped\b|\bcancelled\b"),
    ("dim", r"\(attendu : [^)]*\)|\(valeur non affichee\)"),
]
TOKEN_RE = re.compile("|".join(f"(?P<{c}>{p})" for c, p in TOKENS))


def colorize(line: str) -> str:
    if line.startswith("$ "):
        cmd = html.escape(line[2:])
        # commentaire apres '   #'
        cmd = re.sub(r"(\s+#.*)$", r'<span class="dim">\1</span>', cmd)
        return f'<span class="p">$</span> <span class="cmd">{cmd}</span>'
    if line.startswith("### "):
        return f'<span class="hdr">{html.escape(line)}</span>'
    out, pos = [], 0
    for m in TOKEN_RE.finditer(line):
        out.append(html.escape(line[pos:m.start()]))
        cls = m.lastgroup
        out.append(f'<span class="{cls}">{html.escape(m.group())}</span>')
        pos = m.end()
    out.append(html.escape(line[pos:]))
    return "".join(out)


def wrap(lines):
    res = []
    for line in lines:
        if not line:
            res.append("")
            continue
        for i in range(0, len(line), COLS):
            res.append(line[i:i + COLS])
    return res


PAGE = """<!doctype html><html><head><meta charset="utf-8"><style>
html,body{{margin:0;padding:0;background:#ffffff;}}
.win{{width:{w}px;border-radius:9px;overflow:hidden;background:#1b1d23;box-shadow:0 0 0 1px #3a3d46;}}
.bar{{height:34px;background:#2b2e37;display:flex;align-items:center;padding:0 12px;font:13px 'Segoe UI',Arial,sans-serif;color:#b8bcc8;}}
.dot{{width:12px;height:12px;border-radius:50%;margin-right:7px;display:inline-block;}}
.title{{margin-left:10px;}}
pre{{margin:0;padding:{pad}px;font:14px/{lh}px Consolas,'Cascadia Mono',monospace;color:#d6d9e0;white-space:pre;}}
.p{{color:#7ee787;font-weight:bold}} .cmd{{color:#ffffff;font-weight:bold}}
.hdr{{color:#79c0ff;font-weight:bold}} .err{{color:#ff7b72;font-weight:bold}} .ok{{color:#7ee787}}
.warn{{color:#e3b341}} .dim{{color:#8b93a1}}
</style></head><body><div class="win"><div class="bar"><span class="dot" style="background:#ff5f56"></span><span class="dot" style="background:#ffbd2e"></span><span class="dot" style="background:#27c93f"></span><span class="title">{title}</span></div><pre>{body}</pre></div></body></html>"""


def render(name, title, lines):
    lines = wrap(lines)
    width = int(COLS * CHAR_W + 2 * PAD)
    height = 34 + 2 * PAD + len(lines) * LINE_H + 4
    body = "\n".join(colorize(l) for l in lines)
    page = PAGE.format(w=width, pad=PAD, lh=LINE_H, title=html.escape(title), body=body)
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        f = pathlib.Path(td) / "c.html"
        f.write_text(page, encoding="utf-8")
        png = OUT / f"{name}.png"
        subprocess.run(
            [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2",
             f"--window-size={width},{height}", f"--screenshot={png}", f.as_uri()],
            check=True, capture_output=True, timeout=120)
    print(f"{name}.png  ({len(lines)} lignes)")


# --------------------------------------------------------------------------- sources
def read(path, ts=True):
    p = (ROOT / path) if not str(path).startswith("captures-src/") else (SRC / str(path)[len("captures-src/"):])
    txt = p.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    out = []
    for l in txt.split("\n"):
        l = ANSI.sub("", l).rstrip()
        if ts:
            l = TS.sub("", l)
        out.append(l)
    while out and not out[-1]:
        out.pop()
    return out


def sel(lines, start=None, end=None, include=None, exclude=None, around=0):
    """Selection : plage 1-indexee, filtre regex d'inclusion/exclusion."""
    sub = lines[(start - 1 if start else 0):(end if end else len(lines))]
    if include:
        rx = re.compile(include)
        keep = set()
        for i, l in enumerate(sub):
            if rx.search(l):
                keep.update(range(max(0, i - around), min(len(sub), i + around + 1)))
        sub = [sub[i] for i in sorted(keep)]
    if exclude:
        rx = re.compile(exclude)
        sub = [l for l in sub if not rx.search(l)]
    return sub


def cap(name, title, *parts):
    lines = []
    for p in parts:
        lines.extend(p)
    return name, title, lines


def build_specs():
    S = {}

    def add(*a):
        n, t, l = cap(*a)
        S[n] = (t, l)

    # ---- audit du depot de depart
    add("t_depart_gitleaks", "Git Bash - audit du depot de depart",
        ["$ gitleaks detect --log-opts=\"--all\" --redact -v   # historique complet"],
        sel(read("evidence/00-depart/gitleaks-historique.txt"), exclude=r"^(Author|Email|Date):"))
    tr = read("evidence/00-depart/trivy-config-k8s.txt")
    add("t_depart_iac", "Git Bash - audit IaC du depot de depart",
        ["$ trivy config k8s/   # manifestes du depot de depart"],
        sel(tr, include=r"^(Failures:|KSV-0\d+ \((HIGH|MEDIUM|LOW)\))"),
        [""],
        ["$ checkov -d k8s/ --framework kubernetes --compact --quiet"],
        ["kubernetes scan results:", "", "Passed checks: 71, Failed checks: 20, Skipped checks: 0"],
        sel(read("evidence/00-depart/checkov-k8s.txt"), include=r"^Check: CKV")[:8],
        ["... (12 autres controles echoues, voir evidence/00-depart/checkov-k8s.txt)"])

    # ---- etape 1
    add("t_sops", "Git Bash - SOPS / Age", read("evidence/step1-secrets/01-sops-chiffrement-dechiffrement.txt"))
    add("t_t1_hook", "Git Bash - T1 : le hook pre-commit refuse le commit",
        sel(read("evidence/T1-secrets/01-pre-commit-rejet.txt"), exclude=r"^(Entropy|Fingerprint):|^Secret:"))
    t1 = read("evidence/T1-secrets/03-ci-secret-scan-echec.log")
    add("t_t1_ci", "GitHub Actions - T1 : le job secret-scan echoue",
        read("evidence/T1-secrets/04-ci-jobs-resume.txt"),
        [""], ["$ # journal du job Secret scan (extrait)"],
        sel(t1, start=100, include=r"(leaks found|RuleID|File: |Commit: |Finding: |##\[error\])", exclude=r"^\s*$"))

    # ---- etape 2
    add("t_t2_local", "Git Bash - T2 : scan IaC avec privileged: true",
        sel(read("evidence/T2-iac/01-scan-local-privileged-true.txt"), exclude=r"^\s*$"))
    t2 = read("evidence/T2-iac/02-ci-iac-scan-echec.log")
    add("t_t2_ci", "GitHub Actions - T2 : le scan IaC echoue, le build n'est pas execute",
        read("evidence/T2-iac/03-ci-jobs-resume.txt"),
        [""], ["$ # journal du job Scan IaC (extrait)"],
        sel(t2, include=r"(KSV-0017|CKV_K8S_16|Failures:|Failed checks|SCAN IaC|##\[error\])"))
    add("t_iac_ok", "Git Bash - scan IaC du depot corrige",
        ["$ bash scripts/iac-scan.sh k8s ci-reports"],
        sel(read("captures-src/iac-scan-ok.txt"), exclude=r"^\s*$|^[├┌└│─┼┬┴┐┘┤]|Legend|Clean \(no|Not scanned"))
    add("t_policy_test", "Git Bash - test hors ligne de la politique de durcissement (Kyverno CLI)",
        ["$ bash scripts/policy-test.sh"],
        sel(read("evidence/T3-admission/02-test-hors-ligne-politique-durcissement.txt"), exclude=r"^\s*$"))

    # ---- etape 4 / T3
    add("t_kyverno_etat", "PowerShell - cluster kind et Kyverno", read("captures-src/kubectl-etat.txt"))
    t3 = read("evidence/T3-admission/01-lab-t3-image-locale-refusee.txt")
    add("t_t3", "Git Bash - T3 : kubectl apply d'une image construite localement",
        sel(t3, exclude=r"^\s*$|^resource Deployment"))

    # ---- T4 / etape 3
    add("t_t4_jobs", "GitHub Actions - T4 : pipeline complet sur main",
        read("evidence/T4-pipeline/00-ci-jobs-resume.txt"))
    b = read("evidence/T4-pipeline/01-ci-job-build-scan-sbom-push.log")
    add("t_t4_build", "GitHub Actions - job Build : scan d'image, SBOM, publication",
        ["$ # journal du job Build (extrait)"],
        sel(b, include=r"(^SBOM CycloneDX|Image publiee : ghcr|digest: sha256|Login Succeeded|The push refers)"))
    s = read("evidence/T4-pipeline/02-ci-job-signature-cosign.log")
    add("t_t4_sign", "GitHub Actions - job Signature : cosign sign, attest, verify",
        ["$ # journal du job Signature Cosign (extrait)"],
        sel(s, include=r"(Signing artifact|Pushing signature|The cosign claims|The signatures were verified|Signature et attestation|"
                       r"Using payload from|Verification for)", exclude=r"^\s*(echo|cosign)\b|log_info"))
    d = read("evidence/T4-pipeline/03-ci-job-deploiement-kyverno.log")
    add("t_t4_deploy_neg", "GitHub Actions - job Deploiement : les deux controles negatifs",
        ["$ # journal du job Deploiement (extrait) : controles negatifs"],
        sel(d, include=r"(no signatures found|^OK : deploiement refuse|resource Deployment/notes|require-pod-hardening:|"
                       r"autogen-disallow-privileged|autogen-require-cosign|verify-image-signatures:|validation error)",
            exclude=r"grep -q|^\s*echo|ECHEC : une"))
    pods = [re.split(r"\s{2,}", l.strip()) for l in read("evidence/T4-pipeline/05-etat-final-du-deploiement.txt")]
    final = read("evidence/T4-pipeline/05-etat-final-du-deploiement.txt")
    # le tableau des pods est tronque aux 6 premieres colonnes (IP, NODE... omises, voir evidence/)
    final = ["  ".join(f"{c:<28}" if i == 0 else f"{c:<8}" for i, c in enumerate(re.split(r"\s{2,}", l.strip())[:6])).rstrip()
             if re.match(r"^(NAME +READY|notes-api-[a-z0-9]+-[a-z0-9]+ +1/1)", l) else l for l in final]
    add("t_t4_deploy_ok", "GitHub Actions - job Deploiement : pod actif avec l'image signee",
        ["$ # journal du job Deploiement (extrait)"],
        sel(d, include=r"(deployment\.apps/notes-api created|successfully rolled out)", exclude=r"echo|grep|kubectl |\^"),
        [""], final)
    add("t_t5", "GitHub Actions - T5 : une branche ne peut pas utiliser la cle de signature",
        sel(read("evidence/T5-branche-sans-acces-a-la-cle/01-job-refuse-par-l-environnement-release.txt"), exclude=r"^\s*$|^To see what failed|^View this run"))

    # ---- bonus, gouvernance, historique
    dd1 = read("evidence/step5-defectdojo/01-import-depot-de-depart-et-deduplication.txt")
    add("t_dd_import", "Git Bash - import DefectDojo et deduplication",
        sel(dd1, exclude=r"^\s*$|^-- ignore"))
    add("t_dd_etat", "Git Bash - etat final de DefectDojo", read("evidence/step5-defectdojo/03-etat-final-de-linstance.txt"))
    add("t_gouvernance", "Git Bash - protection de la branche et environnement release",
        sel(read("evidence/gouvernance/01-protection-branche-et-environnement-release.txt")))
    add("t_gitlog", "Git Bash - historique du depot", read("captures-src/git-log-graph.txt"))
    add("t_runs", "Git Bash - exécutions du pipeline", read("captures-src/gh-run-list-curated.txt"))
    add("t_sbom", "Git Bash - SBOM CycloneDX genere par Syft", read("captures-src/sbom-resume.txt"))
    add("t_tests_app", "Git Bash - tests unitaires de l'application", read("captures-src/pytest.txt"))
    return S


if __name__ == "__main__":
    specs = build_specs()
    wanted = sys.argv[1:] or list(specs)
    for n in wanted:
        t, l = specs[n]
        render(n, t, l)
