# Show the whole Terraform block(s) where a sadcloud finding flag is used.
# Use: showblock <module> <flag>     e.g. showblock cloudtrail no_logging
import sys, glob, re, os
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # v2: project folder = parent of scripts/
sys.path.insert(0, os.path.join(root, "src"))
from normalise import blocks, find_block
mod, flag = sys.argv[1], sys.argv[2]
for f in sorted(glob.glob(f"{root}/corpora/sadcloud/modules/aws/{mod}/*.tf")):
    lines = open(f).read().splitlines(); seen = set()
    for i, l in enumerate(lines, 1):
        if re.search(rf"\bvar\.{flag}\b", l):
            b = find_block(blocks(f), i)
            if b and b[0] not in seen:
                seen.add(b[0]); print(f"--- {f.split('/aws/')[1]} : {b[3]} (lines {b[0]}-{b[1]})")
                for n in range(b[0], b[1] + 1): print(f"{n:4} {lines[n-1]}")
