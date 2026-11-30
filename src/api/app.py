from flask import Flask
from flasgger import Swagger
from src.vulnerable.cbc_service import CBCService

from src.api.routes.health.route import health_bp

def criar_app():
    app = Flask(__name__)

    # Configuração das informações do swagger
    app.config["SWAGGER"] ={
        "title": "API - Projeto de Criptografia",
        "description": "Documnetação dos serviços e atques criptográficos.",
        "version": "1.0.0"
    }

    # Configura serviço CBC
    app.config["CBC_SERVICE"] = CBCService(16)

    # Inicialização do Swagger
    Swagger(app)

    # Registro das rotas
    app.register_blueprint(health_bp)
    app.register_blueprint(cbc_bp)

    return app