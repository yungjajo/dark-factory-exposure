"""Source-level check (architect D3): the idempotency fingerprint algorithm is unchanged from stage 1.

usage: python check_fingerprint.py <stage-1-dir> <stage-2-dir>
Compares the AST of app/state.py:fingerprint (and every module-level helper it calls by name) in both trees.
Exit 1 when they differ or the function cannot be found in stage 2.
"""
import ast
import os
import sys


def funcs(path):
    src = open(path, encoding="utf8").read()
    tree = ast.parse(src)
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}


def called(fn):
    return {n.func.id for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}


def main():
    s1, s2 = sys.argv[1], sys.argv[2]
    f1 = funcs(os.path.join(s1, "app", "state.py"))
    f2 = funcs(os.path.join(s2, "app", "state.py"))
    if "fingerprint" not in f2:
        print("FAIL fingerprint missing from stage-2 app/state.py")
        return 1
    names = {"fingerprint"}
    todo = ["fingerprint"]
    while todo:
        for c in called(f1[todo.pop()]):
            if c in f1 and c not in names:
                names.add(c)
                todo.append(c)
    bad = [n for n in sorted(names) if n not in f2 or ast.dump(f1[n]) != ast.dump(f2[n])]
    for n in sorted(names):
        print(("FAIL " if n in bad else "PASS ") + f"app/state.py:{n} identical AST to stage-1")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
