#!/usr/bin/env python3
# Temiz squashed push: HEAD agacindan token'li dosyalari cikarip tek kok-commit
# (parent'siz) olusturur, yeni dala push eder. Yerel main/dallar DOKUNULMAZ.
import subprocess, sys, os

REPO = "/home/z/my-project"
TOKEN = open(os.path.join(REPO, "work/.gh_token")).read().strip()
REMOTE = "github.com/0xByteDeveloper/Laptop_VMWare_Central"
BRANCH = sys.argv[1] if len(sys.argv) > 1 else "main-v2952"

SENSITIVE = [
    "work/.gh_token", "work/.zai_token", "work/.zai_token_fixed",
    "work/assistant_detail.txt", "work/assistant_full.txt",
    "work/assistant_texts.txt", "work/chat_full.json",
    "work/chat_transcript.txt", "work/chats_all.json",
    "work/new_messages.txt", "work/records.json", "work/records2.json",
    "work/user_original_message.txt",
    "download/DEEPWork_kaynak/chat_9534b460_transkript.txt",
]

GITIGNORE = "\n".join([
    "# gizli anahtarlar — ASLA commit'e girmesin (secret-scanning blokladi)",
    "work/.gh_token", "work/.zai_token", "work/.zai_token_fixed",
    "work/assistant_*.txt", "work/chat_*.json", "work/chats_all.json",
    "work/new_messages.txt", "work/records*.json",
    "work/user_original_message.txt",
    "download/DEEPWork_kaynak/chat_9534b460_transkript.txt",
    "",
])

def run(args, env=None, cwd=REPO, check=True, inp=None):
    e = dict(os.environ); e.update(env or {})
    r = subprocess.run(args, cwd=cwd, env=e, capture_output=True, text=True, input=inp)
    if check and r.returncode != 0:
        print("HATA:", " ".join(args[:3]), "\n", r.stdout[-500:], r.stderr[-500:])
        sys.exit(1)
    return r.stdout.strip()

tmpidx = os.path.join(REPO, ".git/tmpidx")
if os.path.exists(tmpidx):
    os.remove(tmpidx)
ENV = {"GIT_INDEX_FILE": tmpidx}

run(["git", "read-tree", "HEAD"], env=ENV)
run(["git", "rm", "-rq", "--cached", "--ignore-unmatch"] + SENSITIVE, env=ENV)

# .gitignore'u gecici indekse yaz (blob + update-index)
gi_path = os.path.join(REPO, ".git/tmp_gitignore")
with open(gi_path, "w") as f:
    f.write(GITIGNORE)
blob = run(["git", "hash-object", "-w", gi_path])
tree_ig = run(["git", "ls-tree", "HEAD", "--", ".gitignore"])
has_gitignore = bool(tree_ig)
if has_gitignore:
    # mevcut .gitignore'u gecici dosyada birlestir
    cur = run(["git", "show", "HEAD:.gitignore"])
    with open(gi_path, "w") as f:
        f.write((cur.rstrip() + "\n\n" + GITIGNORE) if cur.strip() else GITIGNORE)
    blob = run(["git", "hash-object", "-w", gi_path])
run(["git", "update-index", "--add", "--cacheinfo", f"100644,{blob},.gitignore"], env=ENV)

# dogrulama: gecici indekste gercek token kaldi mi?
staged = run(["git", "ls-files"], env=ENV)
grep = subprocess.run(["git", "grep", "-l", "-E",
                       r"github_pat_1[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}",
                       "--cached"], cwd=REPO, env={**os.environ, **ENV},
                      capture_output=True, text=True)
leftover = [l for l in grep.stdout.splitlines() if l.strip()]
if leftover:
    print("TEMIZ DEGIL — token kaldi:", leftover[:8]); sys.exit(1)
print("gecici indeks temiz:", len(staged.splitlines()), "dosya")

tree = run(["git", "write-tree"], env=ENV)
msg = run(["git", "log", "-1", "--format=%B"])
new_msg = ("ControlManagerPRO v2.9.46→v2.9.51 — VMware aski-protokolu tam cozum "
           "(squash, gecissiz)\n\n" + msg.split("\n", 1)[-1].strip() +
           "\n\nNot: token iceren dosyalar agactan cikarildi (.gitignore'a eklendi).")
commit = run(["git", "commit-tree", tree], inp=new_msg)

print("kok-commit:", commit[:12])
push = subprocess.run(["git", "push",
                        f"https://x-access-token:{TOKEN}@{REMOTE}",
                        f"{commit}:refs/heads/{BRANCH}"],
                       cwd=REPO, capture_output=True, text=True, timeout=300)
out = (push.stdout + push.stderr).replace(TOKEN, "<TOKEN>")
print(out[-600:])
print("PUSH", "TAMAM" if push.returncode == 0 else "BASARISIZ", "->", BRANCH)
sys.exit(push.returncode)
