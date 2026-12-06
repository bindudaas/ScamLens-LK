
"""
ScamLens LK - Research Visualisations
Version: 0.1.0

Creates:
1. Confusion matrix
2. Overall performance chart
3. Language-level recall chart
4. Threshold sensitivity chart

Uses the previously generated evaluation predictions.
"""

from pathlib import Path

import pandas as pd
import matplotlib.pyplot as plt

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    ConfusionMatrixDisplay,
)


ROOT = Path(__file__).resolve().parents[1]

DATA_PATH = ROOT / "data" / "processed" / "evaluation_predictions.csv"

FIGURE_DIR = ROOT / "reports" / "figures"

THRESHOLDS = [10, 15, 20, 25, 30, 35, 40, 45, 50, 60, 70, 80]


def calculate_metrics(actual, predicted):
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
    }


def main():

    if not DATA_PATH.exists():
        raise FileNotFoundError(
            "Evaluation predictions not found. "
            "Run the evaluation script first."
        )

    df = pd.read_csv(DATA_PATH)

    required = {
        "label",
        "predicted_label",
        "risk_score",
        "language",
    }

    if not required.issubset(df.columns):
        raise ValueError("Evaluation CSV is missing required columns.")

    FIGURE_DIR.mkdir(parents=True, exist_ok=True)

    actual = df["label"]
    predicted = df["predicted_label"]

    # ------------------------------------------------
    # 1. CONFUSION MATRIX
    # ------------------------------------------------

    matrix = confusion_matrix(
        actual,
        predicted,
        labels=["legitimate", "scam"],
    )

    fig, ax = plt.subplots(figsize=(7, 5))

    display = ConfusionMatrixDisplay(
        confusion_matrix=matrix,
        display_labels=["Legitimate", "Scam"],
    )

    display.plot(
        ax=ax,
        values_format="d",
        colorbar=False,
    )

    ax.set_title("ScamLens LK - Confusion Matrix (Threshold >= 30)")
    ax.set_xlabel("Predicted Label")
    ax.set_ylabel("Actual Label")

    fig.tight_layout()

    fig.savefig(
        FIGURE_DIR / "confusion_matrix.png",
        dpi=200,
    )

    plt.close(fig)

    # ------------------------------------------------
    # 2. OVERALL PERFORMANCE
    # ------------------------------------------------

    overall = calculate_metrics(actual, predicted)

    metric_names = list(overall.keys())
    metric_values = list(overall.values())

    fig, ax = plt.subplots(figsize=(8, 5))

    bars = ax.bar(metric_names, metric_values)

    ax.set_title("ScamLens LK - Overall Performance")
    ax.set_ylabel("Metric Score")
    ax.set_ylim(0, 1.1)

    ax.bar_label(
        bars,
        labels=[f"{value:.3f}" for value in metric_values],
        padding=3,
    )

    fig.tight_layout()

    fig.savefig(
        FIGURE_DIR / "overall_performance.png",
        dpi=200,
    )

    plt.close(fig)

    # ------------------------------------------------
    # 3. LANGUAGE-LEVEL SCAM RECALL
    # ------------------------------------------------

    language_results = []

    for language in sorted(df["language"].unique()):

        subset = df[df["language"] == language]

        metrics = calculate_metrics(
            subset["label"],
            subset["predicted_label"],
        )

        language_results.append({
            "language": language,
            "samples": len(subset),
            "recall": metrics["recall"],
        })

    language_df = pd.DataFrame(language_results)

    fig, ax = plt.subplots(figsize=(9, 5))

    bars = ax.bar(
        language_df["language"],
        language_df["recall"],
    )

    ax.set_title(
        "ScamLens LK - Scam Recall by Language (Synthetic Pilot)"
    )

    ax.set_ylabel("Scam Recall")
    ax.set_ylim(0, 1.2)

    for index, row in language_df.iterrows():
        ax.text(
            index,
            row["recall"] + 0.04,
            f'n={row["samples"]}',
            ha="center",
        )

    ax.set_xlabel("Language")

    fig.tight_layout()

    fig.savefig(
        FIGURE_DIR / "language_recall.png",
        dpi=200,
    )

    plt.close(fig)

    language_df.to_csv(
        ROOT / "reports" / "language_evaluation.csv",
        index=False,
    )

    # ------------------------------------------------
    # 4. THRESHOLD SENSITIVITY
    # ------------------------------------------------

    threshold_results = []

    for threshold in THRESHOLDS:

        predicted_at_threshold = df["risk_score"].apply(
            lambda score: (
                "scam" if score >= threshold else "legitimate"
            )
        )

        metrics = calculate_metrics(
            actual,
            predicted_at_threshold,
        )

        threshold_matrix = confusion_matrix(
            actual,
            predicted_at_threshold,
            labels=["legitimate", "scam"],
        )

        threshold_results.append({
            "threshold": threshold,
            **metrics,
            "TN": threshold_matrix[0, 0],
            "FP": threshold_matrix[0, 1],
            "FN": threshold_matrix[1, 0],
            "TP": threshold_matrix[1, 1],
        })

    threshold_df = pd.DataFrame(threshold_results)

    threshold_df.to_csv(
        ROOT / "data" / "processed" / "threshold_sensitivity.csv",
        index=False,
    )

    fig, ax = plt.subplots(figsize=(9, 5))

    for metric in ["precision", "recall", "f1_score"]:
        ax.plot(
            threshold_df["threshold"],
            threshold_df[metric],
            marker="o",
            label=metric.replace("_", " ").title(),
        )

    ax.set_title("ScamLens LK - Threshold Sensitivity")
    ax.set_xlabel("Risk Score Threshold")
    ax.set_ylabel("Metric Score")
    ax.set_ylim(0, 1.05)

    ax.legend()
    ax.grid(True, alpha=0.3)

    fig.tight_layout()

    fig.savefig(
        FIGURE_DIR / "threshold_sensitivity.png",
        dpi=200,
    )

    plt.close(fig)

    print("\nSCAMLENS LK - VISUALISATION COMPLETED")
    print("=" * 45)

    print("\nOVERALL METRICS")
    print(pd.Series(overall).round(3))

    print("\nLANGUAGE RESULTS")
    print(language_df.to_string(index=False))

    print("\nTHRESHOLD SENSITIVITY")
    print(threshold_df.round(3).to_string(index=False))

    print("\nGENERATED GRAPHS")
    for file in FIGURE_DIR.glob("*.png"):
        print(file)

    print("\nAdditional files:")
    print(ROOT / "reports" / "language_evaluation.csv")
    print(ROOT / "data" / "processed" / "threshold_sensitivity.csv")


if __name__ == "__main__":
    main()
