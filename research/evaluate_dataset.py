
"""
ScamLens LK - Dataset Evaluation
Version: 0.1.0

Evaluates the existing rule-based text detector
against the synthetic pilot dataset.

Prediction threshold:
Risk score >= 30 means predicted scam.
"""

from pathlib import Path

import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)

from app.detectors.text_detector import analyze_message


# Project paths
ROOT = Path(__file__).resolve().parents[1]

DATA_PATH = ROOT / "data" / "raw" / "synthetic_messages.csv"

PREDICTIONS_PATH = (
    ROOT / "data" / "processed" / "evaluation_predictions.csv"
)

REPORT_PATH = ROOT / "reports" / "pilot_evaluation.txt"


# Experimental classification threshold
RISK_THRESHOLD = 30

VALID_LABELS = {"scam", "legitimate"}


def main():

    print("=" * 55)
    print("SCAMLENS LK - PILOT DATASET EVALUATION")
    print("=" * 55)

    # Load dataset
    if not DATA_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATA_PATH}"
        )

    df = pd.read_csv(DATA_PATH, encoding="utf-8")

    # Validate required columns
    required_columns = [
        "sample_id",
        "message",
        "label",
        "language",
        "scenario",
        "source",
    ]

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing columns: {missing_columns}"
        )

    if df[required_columns].isnull().any().any():
        raise ValueError(
            "Dataset contains missing required values."
        )

    if df["sample_id"].duplicated().any():
        raise ValueError(
            "Duplicate sample IDs detected."
        )

    if not set(df["label"].unique()).issubset(VALID_LABELS):
        raise ValueError(
            "Dataset contains unsupported labels."
        )

    print(f"\nDataset samples: {len(df)}")
    print(f"Prediction threshold: {RISK_THRESHOLD}")

    # Run rule-based detection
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

    # Convert risk score into a binary prediction
    df["predicted_label"] = df["risk_score"].apply(
        lambda score: (
            "scam"
            if score >= RISK_THRESHOLD
            else "legitimate"
        )
    )

    y_true = df["label"]
    y_pred = df["predicted_label"]

    # Overall evaluation metrics
    accuracy = accuracy_score(y_true, y_pred)

    precision = precision_score(
        y_true,
        y_pred,
        pos_label="scam",
        zero_division=0,
    )

    recall = recall_score(
        y_true,
        y_pred,
        pos_label="scam",
        zero_division=0,
    )

    f1 = f1_score(
        y_true,
        y_pred,
        pos_label="scam",
        zero_division=0,
    )

    # Confusion matrix:
    # Rows = actual labels
    # Columns = predicted labels
    # Order = legitimate, scam
    matrix = confusion_matrix(
        y_true,
        y_pred,
        labels=["legitimate", "scam"],
    )

    # Detailed classification report
    detailed_report = classification_report(
        y_true,
        y_pred,
        labels=["legitimate", "scam"],
        target_names=["legitimate", "scam"],
        digits=3,
        zero_division=0,
    )

    # Evaluate each language separately
    language_results = []

    for language in sorted(df["language"].unique()):

        language_df = df[df["language"] == language]

        language_true = language_df["label"]
        language_pred = language_df["predicted_label"]

        language_results.append({
            "language": language,
            "samples": len(language_df),
            "accuracy": accuracy_score(
                language_true,
                language_pred,
            ),
            "precision": precision_score(
                language_true,
                language_pred,
                pos_label="scam",
                zero_division=0,
            ),
            "recall": recall_score(
                language_true,
                language_pred,
                pos_label="scam",
                zero_division=0,
            ),
            "f1_score": f1_score(
                language_true,
                language_pred,
                pos_label="scam",
                zero_division=0,
            ),
        })

    language_df = pd.DataFrame(language_results)

    # Save prediction dataset
    PREDICTIONS_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    df.to_csv(
        PREDICTIONS_PATH,
        index=False,
        encoding="utf-8-sig",
    )

    # Prepare evaluation report
    lines = [
        "SCAMLENS LK - PILOT EVALUATION REPORT",
        "=" * 50,
        "",
        "Dataset type: Synthetic pilot dataset",
        f"Total samples: {len(df)}",
        f"Risk threshold: {RISK_THRESHOLD}",
        "Positive class: scam",
        "",
        "OVERALL METRICS",
        "-" * 30,
        f"Accuracy:  {accuracy:.3f}",
        f"Precision: {precision:.3f}",
        f"Recall:    {recall:.3f}",
        f"F1-score:  {f1:.3f}",
        "",
        "CONFUSION MATRIX",
        "-" * 30,
        "Rows = actual; columns = predicted",
        "Order: legitimate, scam",
        str(matrix),
        "",
        "INTERPRETATION",
        f"True negatives:  {matrix[0, 0]}",
        f"False positives: {matrix[0, 1]}",
        f"False negatives: {matrix[1, 0]}",
        f"True positives:  {matrix[1, 1]}",
        "",
        "CLASSIFICATION REPORT",
        "-" * 30,
        detailed_report,
        "",
        "LANGUAGE-LEVEL METRICS",
        "-" * 30,
        language_df.to_string(index=False),
        "",
        "LIMITATIONS",
        "-" * 30,
        "This is a small synthetic pilot dataset.",
        "Metrics do not represent real-world detection performance.",
        "Language-level results are particularly limited by small sample sizes.",
        "The risk threshold has not been optimised or independently validated.",
    ]

    report_text = "\n".join(lines)

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    REPORT_PATH.write_text(
        report_text,
        encoding="utf-8",
    )

    # Display results
    print("\nOVERALL METRICS")
    print("-" * 35)
    print(f"Accuracy:  {accuracy:.3f}")
    print(f"Precision: {precision:.3f}")
    print(f"Recall:    {recall:.3f}")
    print(f"F1-score:  {f1:.3f}")

    print("\nCONFUSION MATRIX")
    print(matrix)

    print("\nCLASSIFICATION REPORT")
    print(detailed_report)

    print("\nLANGUAGE-LEVEL RESULTS")
    print(language_df.to_string(index=False))

    print("\nFILES GENERATED")
    print(PREDICTIONS_PATH)
    print(REPORT_PATH)

    print("\nEvaluation completed.")


if __name__ == "__main__":
    main()
