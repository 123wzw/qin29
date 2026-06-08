from flask import Flask
from flask_cors import CORS


def create_app():
    app = Flask(__name__)
    CORS(app)

    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

    from .routes import api_bp
    app.register_blueprint(api_bp, url_prefix="/api")

    @app.route("/")
    def index():
        return {
            "name": "FormalVerify API",
            "version": "0.1.0",
            "description": "智能合约形式化验证安全分析平台",
            "endpoints": {
                "analyze": "POST /api/analyze",
                "cfg": "POST /api/cfg",
                "ddg": "POST /api/ddg",
                "ir": "POST /api/ir",
            },
        }

    return app
