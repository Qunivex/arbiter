from fastapi import APIRouter

router = APIRouter()


@router.get("/metrics")
async def metrics() -> dict[str, object]:
    # Prometheus-compatible metrics endpoint — full implementation in a later week
    return {"status": "stub", "info": "metrics not yet implemented"}
