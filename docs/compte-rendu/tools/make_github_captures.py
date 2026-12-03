#!/usr/bin/env python3
"""
Captures d'ecran des pages PUBLIQUES du depot GitHub (Chrome headless, sans connexion).

Le depot etant public, les pages ci-dessous sont visibles sans compte : le script charge
chaque URL dans Chrome et enregistre le rendu tel quel (aucun retouche).

Usage : python docs/compte-rendu/tools/make_github_captures.py [nom ...]
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
OUT = ROOT / "docs" / "compte-rendu" / "figures"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
REPO = "https://github.com/YassineDHML/tp4-devsecops-supply-chain"

# nom : (chemin, hauteur de fenetre en px)
PAGES = {
    "g_repo": ("", 1440),
    "g_commits": ("/commits/main", 1760),
    "g_branches": ("/branches/all", 540),
    "g_actions": ("/actions", 1655),
    "g_run_t4": ("/actions/runs/47085652932", 1135),
    "g_run_t1": ("/actions/runs/47083227466", 1120),
    "g_run_t2": ("/actions/runs/47083311626", 1215),
    "g_run_t5": ("/actions/runs/47087337994", 860),
    "g_run_dernier": ("/actions/runs/47094468146", 1135),
    "g_job_t1": ("/actions/runs/47083227466/job/144172348635", 720),
    "g_job_t2": ("/actions/runs/47083311626/job/144172786347", 760),
    "g_job_build": ("/actions/runs/47085652932/job/144181392907", 900),
    "g_job_sign": ("/actions/runs/47085652932/job/144182294456", 900),
    "g_job_deploy": ("/actions/runs/47085652932/job/144182527283", 1010),
    "g_secret_chiffre": ("/blob/main/secrets/notes-api-secret.enc.yaml", 850),
}


def shot(name, path, height):
    png = OUT / f"{name}.png"
    subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
         "--virtual-time-budget=25000", f"--window-size=1280,{height}", f"--screenshot={png}", REPO + path],
        check=True, capture_output=True, timeout=180)
    print(f"{name}.png  {png.stat().st_size // 1024} Ko")


if __name__ == "__main__":
    for n in (sys.argv[1:] or PAGES):
        shot(n, *PAGES[n])
