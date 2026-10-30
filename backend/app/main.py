from fastapi import FastAPI

app = FastAPI(title="SupplyChain Sentinel: TrustVerify")


@app.get("/")
def root() -> dict[str, str]:
    return {
        "message": "Welcome to SupplyChain Sentinel: TrustVerify. Visit /docs for the API documentation."
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "TrustVerify API"}
