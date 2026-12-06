
"""
ScamLens LK - Untouched Synthetic Holdout Evaluation

Evaluates the frozen detector on a separate dataset.
Does not modify detection rules.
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

DATA_PATH = ROOT / "data" / "raw" / "holdout_messages.csv"

PREDICTION_PATH = (
    ROOT / "data" / "processed" / "holdout_predictions.csv"
)

OVERALL_PATH = (
    ROOT / "reports" / "holdout_overall_results.csv"
)

LANGUAGE_PATH = (
    ROOT / "reports" / "holdout_language_results.csv"
)

ERROR_PATH = (
    ROOT / "reports" / "holdout_errors.csv"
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
    print("SCAMLENS LK - HOLDOUT EVALUATION")
    print("=" * 55)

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

    if df["sample_id"].duplicated().any():
        raise ValueError("Duplicate sample IDs detected.")

    if set(df["label"].unique()) != {"scam", "legitimate"}:
        raise ValueError("Unexpected labels detected.")

    # Run the frozen detector.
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

    # Evaluate preselected thresholds.
    for threshold in THRESHOLDS:

        prediction_column = f"prediction_at_{threshold}"

        df[prediction_column] = df["risk_score"].apply(
            lambda score: (
                "scam"
                if score >= threshold
                else "legitimate"
            )
        )

        overall = calculate_metrics(
            df["label"],
            df[prediction_column],
        )

        overall_results.append({
            "threshold": threshold,
            **overall,
        })

        for language in sorted(df["language"].unique()):

            subset = df[df["language"] == language]

            metrics = calculate_metrics(
                subset["label"],
                subset[prediction_column],
            )

            language_results.append({
                "language": language,
                "threshold": threshold,
                "samples": len(subset),
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1_score": metrics["f1_score"],
                "FN": metrics["FN"],
                "FP": metrics["FP"],
            })

    # Preserve errors at the candidate threshold of 15.
    errors = df[
        (
            (df["label"] == "scam")
            & (df["prediction_at_15"] == "legitimate")
        )
        |
        (
            (df["label"] == "legitimate")
            & (df["prediction_at_15"] == "scam")
        )
    ].copy()

    errors["error_type"] = errors.apply(
        lambda row: (
            "False Negative"
            if row["label"] == "scam"
            else "False Positive"
        ),
        axis=1,
    )

    overall_df = pd.DataFrame(overall_results)
    language_df = pd.DataFrame(language_results)

    # Save separate holdout evidence.
    df.to_csv(PREDICTION_PATH, index=False, encoding="utf-8-sig")

    overall_df.to_csv(OVERALL_PATH, index=False)
    language_df.to_csv(LANGUAGE_PATH, index=False)
    errors.to_csv(ERROR_PATH, index=False)

    print(f"\nDataset samples: {len(df)}")

    print("\nOVERALL RESULTS")
    print(overall_df.round(3).to_string(index=False))

    print("\nLANGUAGE-LEVEL RESULTS")
    print(language_df.round(3).to_string(index=False))

    print("\nERROR ANALYSIS AT THRESHOLD 15")

    if errors.empty:
        print("No classification errors.")
    else:
        print(
            errors[
                [
                    "sample_id",
                    "label",
                    "language",
                    "risk_score",
                    "error_type",
                    "matched_categories",
                ]
            ].to_string(index=False)
        )

    print("\nGENERATED FILES")
    print(PREDICTION_PATH)
    print(OVERALL_PATH)
    print(LANGUAGE_PATH)
    print(ERROR_PATH)

    print("\nHoldout evaluation completed.")


if __name__ == "__main__":
    main()
