import argparse, random, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".agents/skills/world/scripts"))
from wld.linter import lint_semantic_precision

LEXICON = {
    "canonical_terms": {"NetPaidAmount": {"definition": "Captured minor currency units minus discounts.", "forbidden_synonyms": ["list_price", "order_total"]}, "RenderFrame": {"definition": "Single output frame.", "forbidden_synonyms": ["video_pic"]}},
    "banned_vague_tokens": ["smoothly", "properly", "cleanly", "fast", "minimal", "robust"],
}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cases", type=int, default=500)
    p.add_argument("--seed", type=int, default=1337)
    args = p.parse_args()
    rng = random.Random(args.seed)
    for i in range(args.cases):
        mode = rng.choice(["synonym", "unquantified_weasel", "quantified_fast", "clean_long"])
        if mode == "synonym":
            syn = rng.choice(["list_price", "order_total", "video_pic"])
            issues = lint_semantic_precision(f"Refund never exceeds {syn}.", "test", LEXICON)
            assert any(x["code"] == "ERR_LEXICON_SYNONYM" for x in issues)
        elif mode == "unquantified_weasel":
            w = rng.choice(["smoothly", "properly", "cleanly", "fast", "robust"])
            issues = lint_semantic_precision(f"Pipeline runs {w}.", "test", LEXICON)
            assert any(x["code"] == "ERR_UNFALSIFIABLE_WEASEL" for x in issues)
        elif mode == "quantified_fast":
            ms = rng.randint(1, 500)
            assert lint_semantic_precision(f"RenderFrame stays fast (<= {ms} ms).", "test", LEXICON) == []
        else:
            words = " ".join(["token"] * rng.randint(26, 45))
            assert lint_semantic_precision(f"NetPaidAmount is verified across {words} with 0 errors.", "test", LEXICON) == []
    print(f"KRN-02 PASS: {args.cases} randomized semantic-precision cases verified.")

if __name__ == "__main__":
    main()
