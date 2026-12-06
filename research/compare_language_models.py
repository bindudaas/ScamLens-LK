
"""
ScamLens LK - English-only vs Multilingual Comparison

Both approaches use:
- The same synthetic dataset
- The same risk threshold
- The same scoring weights

English-only rules exclude Sinhala, Tamil,
Singlish and Tanglish-specific patterns.
"""

from pathlib import Path

import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

from app.detectors.text_detector import (
    analyze_message,
    SCAM_RULES,
)


ROOT = Path(__file__).resolve().parents[1]

DATA_PATH = ROOT / "data" / "raw" / "synthetic_messages.csv"

OUTPUT_PATH = ROOT / "reports" / "model_comparison.csv"

LANGUAGE_PATH = ROOT / "reports" / "language_model_comparison.csv"

RISK_THRESHOLD = 30


# Explicit English-only patterns.
ENGLISH_PATTERNS = {
    "urgency": [
        "immediately",
        "urgent action required",
        "today only",
        "within 24 hours",
        "account will be blocked",
    ],

    "account_impersonation": [
        "bank account suspended",
        "verify your bank account",
        "account verification required",
        "update your banking details",
    ],

    "credential_request": [
        "enter your password",
        "share your otp",
        "send your otp",
        "verify your pin",
        "provide your password",
        "share your banking details",
    ],

    "financial_request": [
        "pay a registration fee",
        "transfer money now",
        "pay to release your parcel",
        "claim processing fee",
        "send payment immediately",
        "pay an advance fee",
        "send money to claim your prize",
        "deposit money to receive your reward",
        "pay delivery charges to release your parcel",
        "registration payment required",
    ],

    "prize_or_job_scam": [
        "you have won a prize",
        "claim your free reward",
        "guaranteed online income",
        "job offer registration fee",
        "earn money instantly",
        "free gift waiting",
    ],
}


def calculate_metrics(actual, predicted):

    matrix = confusion_matrix(
        actual,
        predicted,
        labels=["legitimate", "scam"],
    )

    return {
        "accuracy": accuracy_score(actual, predicted),
        "precision": precision_score(
            actual, predicted, pos_label="scam", zero_division=0
        ),
        "recall": recall_score(
            actual, predicted, pos_label="scam", zero_division=0
        ),
        "f1_score": f1_score(
            actual, predicted, pos_label="scam", zero_division=0
        ),
        "TN": matrix[0, 0],
        "FP": matrix[0, 1],
        "FN": matrix[1, 0],
        "TP": matrix[1, 1],
    }


def main():

    df = pd.read_csv(DATA_PATH, encoding="utf-8")

    required_columns = {
        "message",
        "label",
        "language",
    }

    if not required_columns.issubset(df.columns):
        raise ValueError("Dataset is missing required columns.")

    if df.empty or df[list(required_columns)].isnull().any().any():
        raise ValueError("Dataset is empty or contains missing values.")

    # Construct the English-only rule set.
    english_rules = {
        category: {
            **rule,
            "patterns": ENGLISH_PATTERNS[category],
        }
        for category, rule in SCAM_RULES.items()
    }

    # Run the same messages through both approaches.
    multilingual_results = df["message"].apply(
        lambda message: analyze_message(
            message,
            rules=SCAM_RULES,
        )
    )

    english_results = df["message"].apply(
        lambda message: analyze_message(
            message,
            rules=english_rules,
        )
    )

    # Store risk scores.
    df["multilingual_score"] = multilingual_results.apply(
        lambda result: result["risk_score"]
    )

    df["english_only_score"] = english_results.apply(
        lambda result: result["risk_score"]
    )

    # Apply identical classification thresholds.
    df["multilingual_prediction"] = df[
        "multilingual_score"
    ].apply(
        lambda score: (
            "scam" if score >= RISK_THRESHOLD else "legitimate"
        )
    )

    df["english_only_prediction"] = df[
        "english_only_score"
    ].apply(
        lambda score: (
            "scam" if score >= RISK_THRESHOLD else "legitimate"
        )
    )

    actual = df["label"]

    # Overall comparison.
    multilingual_metrics = calculate_metrics(
        actual,
        df["multilingual_prediction"],
    )

    english_metrics = calculate_metrics(
        actual,
        df["english_only_prediction"],
    )

    comparison = pd.DataFrame([
        {
            "model": "English-only",
            **english_metrics,
        },
        {
            "model": "Multilingual",
            **multilingual_metrics,
        },
    ])

    # Language-level comparison.
    language_results = []

    for language in sorted(df["language"].unique()):

        subset = df[df["language"] == language]

        english = calculate_metrics(
            subset["label"],
            subset["english_only_prediction"],
        )

        multilingual = calculate_metrics(
            subset["label"],
            subset["multilingual_prediction"],
        )

        for model_name, metrics in [
            ("English-only", english),
            ("Multilingual", multilingual),
        ]:

            language_results.append({
                "language": language,
                "model": model_name,
                "samples": len(subset),
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1_score": metrics["f1_score"],
            })

    language_comparison = pd.DataFrame(language_results)

    # Save results.
    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    comparison.to_csv(OUTPUT_PATH, index=False)

    language_comparison.to_csv(
        LANGUAGE_PATH,
        index=False,
    )

    # Display results.
    print("\nSCAMLENS LK - MODEL COMPARISON")
    print("=" * 55)

    print(f"Dataset samples: {len(df)}")
    print(f"Classification threshold: {RISK_THRESHOLD}")

    print("\nOVERALL COMPARISON")
    print(comparison.round(3).to_string(index=False))

    print("\nLANGUAGE-LEVEL COMPARISON")
    print(
        language_comparison.round(3).to_string(index=False)
    )

    print("\nGENERATED FILES")
    print(OUTPUT_PATH)
    print(LANGUAGE_PATH)

    print("\nComparison completed.")


if __name__ == "__main__":
    main()
