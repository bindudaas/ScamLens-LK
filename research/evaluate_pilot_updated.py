
"""
ScamLens LK - Updated Pilot Evaluation

Evaluates the improved detection rules against
the original 24-message pilot dataset.

Compares thresholds 15 and 30.
Preserves the original baseline reports.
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

DATA_PATH = ROOT / "data" / "raw" / "synthetic_messages.csv"

PREDICTIONS_PATH = (
    ROOT / "data" / "processed" / "pilot_updated_predictions.csv"
)

OVERALL_PATH = (
    ROOT / "reports" / "pilot_updated_threshold_comparison.csv"
)

LANGUAGE_PATH = (
    ROOT / "reports" / "pilot_updated_language_comparison.csv"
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

    df = pd.read_csv(DATA_PATH, encoding="utf-8")

    required = {
        "sample_id",
        "message",
        "label",
        "language",
    }

    if not required.issubset(df.columns):
        raise ValueError("Required columns are missing.")

    if df.empty or df[list(required)].isnull().any().any():
        raise ValueError("Dataset is empty or has missing values.")

    # Analyse all messages using the updated rules.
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

    overall_results = []
    language_results = []

    actual = df["label"]

    for threshold in THRESHOLDS:

        prediction_column = f"prediction_at_{threshold}"

        df[prediction_column] = df["risk_score"].apply(
            lambda score: (
                "scam" if score >= threshold else "legitimate"
            )
        )

        metrics = calculate_metrics(
            actual,
            df[prediction_column],
        )

        overall_results.append({
            "threshold": threshold,
            **metrics,
        })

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

    # Save results separately from the original baseline.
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

    overall_df.to_csv(OVERALL_PATH, index=False)

    language_df.to_csv(LANGUAGE_PATH, index=False)

    print("\nSCAMLENS LK - UPDATED PILOT EVALUATION")
    print("=" * 50)

    print(f"\nDataset samples: {len(df)}")

    print("\nOVERALL RESULTS")
    print(overall_df.round(3).to_string(index=False))

    print("\nLANGUAGE-LEVEL RESULTS")
    print(language_df.round(3).to_string(index=False))

    print("\nGENERATED FILES")
    print(PREDICTIONS_PATH)
    print(OVERALL_PATH)
    print(LANGUAGE_PATH)

    print("\nUpdated pilot evaluation completed.")


if __name__ == "__main__":
    main()
