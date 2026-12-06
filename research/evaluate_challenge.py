
"""
ScamLens LK - Challenge Dataset Evaluation
Version: 0.1.0

Evaluates the unchanged text detector against
the synthetic challenge dataset.

Compares thresholds 15 and 30.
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

from app.detectors.text_detector import analyze_message


ROOT = Path(__file__).resolve().parents[1]

DATA_PATH = ROOT / "data" / "raw" / "challenge_messages.csv"

PREDICTIONS_PATH = (
    ROOT / "data" / "processed" / "challenge_predictions.csv"
)

OVERALL_PATH = (
    ROOT / "reports" / "challenge_threshold_comparison.csv"
)

LANGUAGE_PATH = (
    ROOT / "reports" / "challenge_language_comparison.csv"
)

THRESHOLDS = [15, 30]


def calculate_metrics(actual, predicted):

    matrix = confusion_matrix(
        actual,
        predicted,
        labels=["legitimate", "scam"],
    )

    return {
        "accuracy": accuracy_score(actual, predicted),

        "precision": precision_score(
            actual,
            predicted,
            pos_label="scam",
            zero_division=0,
        ),

        "recall": recall_score(
            actual,
            predicted,
            pos_label="scam",
            zero_division=0,
        ),

        "f1_score": f1_score(
            actual,
            predicted,
            pos_label="scam",
            zero_division=0,
        ),

        "TN": matrix[0, 0],
        "FP": matrix[0, 1],
        "FN": matrix[1, 0],
        "TP": matrix[1, 1],
    }


def main():

    print("=" * 55)
    print("SCAMLENS LK - CHALLENGE DATASET EVALUATION")
    print("=" * 55)

    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Challenge dataset not found: {DATA_PATH}"
        )

    df = pd.read_csv(DATA_PATH, encoding="utf-8")

    required = {
        "sample_id",
        "message",
        "label",
        "language",
    }

    if not required.issubset(df.columns):
        raise ValueError("Required dataset columns are missing.")

    if df.empty:
        raise ValueError("Challenge dataset is empty.")

    if df[list(required)].isnull().any().any():
        raise ValueError("Missing values detected.")

    if not set(df["label"].unique()).issubset(
        {"scam", "legitimate"}
    ):
        raise ValueError("Unsupported labels detected.")

    # Run the unchanged detector.
    results = df["message"].apply(analyze_message)

    df["risk_score"] = results.apply(
        lambda result: result["risk_score"]
    )

    df["risk_level"] = results.apply(
        lambda result: result["risk_level"]
    )

    df["matched_categories"] = results.apply(
        lambda result: ", ".join(
            finding["category"]
            for finding in result["findings"]
        )
    )

    actual = df["label"]

    overall_results = []
    language_results = []

    # Evaluate each threshold.
    for threshold in THRESHOLDS:

        prediction_column = f"prediction_at_{threshold}"

        df[prediction_column] = df["risk_score"].apply(
            lambda score: (
                "scam"
                if score >= threshold
                else "legitimate"
            )
        )

        predicted = df[prediction_column]

        metrics = calculate_metrics(actual, predicted)

        overall_results.append({
            "threshold": threshold,
            **metrics,
        })

        # Evaluate each language separately.
        for language in sorted(df["language"].unique()):

            subset = df[df["language"] == language]

            language_metrics = calculate_metrics(
                subset["label"],
                subset[prediction_column],
            )

            language_results.append({
                "language": language,
                "threshold": threshold,
                "samples": len(subset),
                "accuracy": language_metrics["accuracy"],
                "precision": language_metrics["precision"],
                "recall": language_metrics["recall"],
                "f1_score": language_metrics["f1_score"],
                "FN": language_metrics["FN"],
                "FP": language_metrics["FP"],
            })

    overall_df = pd.DataFrame(overall_results)
    language_df = pd.DataFrame(language_results)

    # Save outputs.
    PREDICTIONS_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    OVERALL_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    df.to_csv(
        PREDICTIONS_PATH,
        index=False,
        encoding="utf-8-sig",
    )

    overall_df.to_csv(
        OVERALL_PATH,
        index=False,
    )

    language_df.to_csv(
        LANGUAGE_PATH,
        index=False,
    )

    # Display results.
    print(f"\nDataset samples: {len(df)}")
    print("\nOVERALL RESULTS")
    print(overall_df.round(3).to_string(index=False))

    print("\nLANGUAGE-LEVEL RESULTS")
    print(language_df.round(3).to_string(index=False))

    # Show missed scam messages at threshold 15.
    missed = df[
        (df["label"] == "scam")
        & (df["prediction_at_15"] == "legitimate")
    ]

    print("\nMISSED SCAM MESSAGES AT THRESHOLD 15")

    if missed.empty:
        print("No missed scam examples in this challenge dataset.")
    else:
        print(
            missed[
                [
                    "sample_id",
                    "language",
                    "message",
                    "risk_score",
                    "matched_categories",
                ]
            ].to_string(index=False)
        )

    print("\nGENERATED FILES")
    print(PREDICTIONS_PATH)
    print(OVERALL_PATH)
    print(LANGUAGE_PATH)

    print("\nChallenge evaluation completed.")


if __name__ == "__main__":
    main()
