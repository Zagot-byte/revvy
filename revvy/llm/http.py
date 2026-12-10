"""HTTP helper: POST JSON with retry/backoff. Stdlib only (urllib)."""
import json
import random
import time
import urllib.error
import urllib.request
from revvy.llm.base import ProviderAuthError, ProviderRequestError

_RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}
_AUTH_STATUS = {401, 403}
_REDACT = {"authorization", "x-api-key", "api-key"}


def _safe_headers(headers: dict) -> dict:
    """Return headers with auth values redacted (for logging)."""
    return {
        k: ("***" if k.lower() in _REDACT else v)
        for k, v in headers.items()
    }


def post_json(
    url: str,
    body: dict,
    headers: dict,
    timeout: int = 600,
    retries: int = 3,
) -> dict:
    """
    POST JSON body to url, return parsed response dict.
    Retries on transient errors with exponential backoff + jitter.
    Raises ProviderAuthError on 401/403, ProviderRequestError on 400,
    ProviderError on persistent failures.
    """
    payload = json.dumps(body).encode("utf-8")
    h = {"Content-Type": "application/json", **headers}

    last_error: Exception | None = None

    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=payload, headers=h, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                return json.loads(raw)

        except urllib.error.HTTPError as e:
            status = e.code
            body_text = e.read().decode("utf-8", errors="replace")[:500]

            if status in _AUTH_STATUS:
                raise ProviderAuthError(f"HTTP {status}: auth failed — check API key")
            if status == 400:
                raise ProviderRequestError(f"HTTP 400: bad request — {body_text}")

            if status in _RETRY_STATUS and attempt < retries:
                # Check Retry-After header
                retry_after = e.headers.get("Retry-After")
                if retry_after:
                    wait = float(retry_after)
                else:
                    wait = (2 ** attempt) + random.uniform(0, 1)
                last_error = ProviderRequestError(f"HTTP {status}: {body_text}")
                time.sleep(wait)
                continue

            raise ProviderRequestError(f"HTTP {status}: {body_text}")

        except urllib.error.URLError as e:
            last_error = ProviderRequestError(f"Connection error: {e.reason}")
            if attempt < retries:
                time.sleep((2 ** attempt) + random.uniform(0, 0.5))
                continue
            raise last_error

        except TimeoutError:
            last_error = ProviderRequestError(f"Request timeout after {timeout}s")
            if attempt < retries:
                time.sleep(2 ** attempt)
                continue
            raise last_error

    raise last_error or ProviderRequestError("All retries exhausted")


def get_json(url: str, headers: dict, timeout: int = 30) -> dict:
    """GET JSON from url. No retries (used for capabilities probe)."""
    h = {"Accept": "application/json", **headers}
    req = urllib.request.Request(url, headers=h, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        status = e.code
        if status in _AUTH_STATUS:
            raise ProviderAuthError(f"HTTP {status}")
        raise ProviderRequestError(f"HTTP {status}")
    except Exception as e:
        raise ProviderRequestError(str(e))
