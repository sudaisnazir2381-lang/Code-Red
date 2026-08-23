import os

from dotenv import load_dotenv

load_dotenv()  # python run.py doesn't get Flask CLI's automatic .env loading

from app import create_app

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug = app.config["DEBUG"]
    # Flask's dev server is fine for local dev; use gunicorn/uwsgi in prod.
    app.run(host="127.0.0.1", port=port, debug=debug)
