import os
import uvicorn

mode = os.environ.get("APP_MODE", "api")
if mode == "api":
    from .api import app
else:
    from .agents import application
    app = application(mode)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port={"api": 8000, "agent": 8080, "sidecar": 8081, "runtime": 8080}[mode],
        access_log=False)
