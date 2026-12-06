import pytest

from app.web import create_app


@pytest.fixture
def client():

    app = create_app()

    app.config["TESTING"] = True

    return app.test_client()


def test_home_page_loads(client):

    response = client.get("/")

    assert response.status_code == 200
    assert b"ScamLens" in response.data


def test_message_analysis_from_web_form(client):

    response = client.post(
        "/",
        data={
            "message": "Please share your OTP.",
            "url": ""
        }
    )

    assert response.status_code == 200
    assert b"25/100" in response.data
    assert b"Credential Request" in response.data


def test_url_analysis_from_web_form(client):

    response = client.post(
        "/",
        data={
            "message": "Please verify your account.",
            "url": "http://192.0.2.10/login"
        }
    )

    assert response.status_code == 200
    assert b"35/100" in response.data
    assert b"URL Threat Assessment" in response.data


def test_empty_message_shows_error(client):

    response = client.post(
        "/",
        data={
            "message": "",
            "url": ""
        }
    )

    assert response.status_code == 200
    assert b"Message cannot be empty." in response.data