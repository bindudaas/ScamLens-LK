"""
ScamLens LK - Flask Web Application
Version: 0.1.0
"""

from flask import Flask, render_template, request

from app.analyzer import analyze_content


def create_app():

    app = Flask(__name__)

    @app.route("/", methods=["GET", "POST"])
    def index():

        result = None
        error = None

        message = ""
        url = ""

        if request.method == "POST":

            message = request.form.get("message", "")
            url = request.form.get("url", "")

            try:
                result = analyze_content(
                    message,
                    url.strip() or None
                )

            except (ValueError, TypeError) as exc:
                error = str(exc)

        return render_template(
            "index.html",
            result=result,
            error=error,
            message=message,
            url=url
        )

    return app