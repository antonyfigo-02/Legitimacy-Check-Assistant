import os
from app import create_app

env_name = os.getenv("FLASK_ENV", "development")
app = create_app(env_name)

if __name__ == "__main__":
    host = app.config.get("HOST", "127.0.0.1")
    port = app.config.get("PORT", 5000)
    debug = app.config.get("DEBUG", True)
    
    print(f"=================================================")
    print(f" IDGuard API Server starting on http://{host}:{port}")
    print(f" Environment: {env_name}")
    print(f" Health check: http://{host}:{port}/api/health")
    print(f"=================================================")
    
    app.run(host=host, port=port, debug=debug)

