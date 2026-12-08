"""Optional Foundry Local REST client using only the standard library."""

import http.client
import json
import os
from dataclasses import dataclass
from time import perf_counter
from urllib.parse import urlsplit


class FoundryError(RuntimeError):
    pass


class RuntimeUnavailable(FoundryError):
    pass


class ModelUnavailable(FoundryError):
    pass


class RequestTimeout(FoundryError):
    pass


class InvalidResponse(FoundryError):
    pass


class EndpointUnavailable(RuntimeUnavailable):
    pass


@dataclass(frozen=True)
class Completion:
    content: str
    model_id: str
    seconds: float
    finish_reason: str = "stop"


class FoundryLocal:
    def __init__(self, endpoint, model_id, timeout=240):
        parts = urlsplit(endpoint)
        port = parts.port
        if (parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "::1", "localhost"}
                or parts.username is not None or parts.password is not None
                or parts.path not in {"", "/"} or parts.query or parts.fragment or not port):
            raise ValueError("Use an HTTP loopback endpoint with its explicit Foundry Local port.")
        self.host = "127.0.0.1" if parts.hostname == "localhost" else parts.hostname
        self.port = port
        self.model_id = model_id.strip()
        self.timeout = timeout

    @classmethod
    def from_environment(cls):
        return cls(os.getenv("WINTRACE_FOUNDRY_ENDPOINT", "http://127.0.0.1:39839"),
                   os.getenv("WINTRACE_FOUNDRY_MODEL", ""))

    def _request(self, path, payload=None):
        # Direct TCP connection: no DNS, proxy settings or redirect handling.
        connection = http.client.HTTPConnection(
            self.host, self.port, timeout=self.timeout if payload is not None else 3
        )
        try:
            connection.request("POST" if payload is not None else "GET", path,
                               body=None if payload is None else json.dumps(payload).encode("utf-8"),
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status == 404 and payload is not None:
                raise ModelUnavailable("Foundry Local could not find the configured model.")
            if response.status == 404:
                raise EndpointUnavailable("The Foundry Local server does not expose this endpoint.")
            if response.status != 200:
                raise RuntimeUnavailable(f"Foundry Local request failed (HTTP {response.status}).")
            body = response.read(262145)
            if len(body) > 262144:
                raise InvalidResponse("Foundry Local response exceeds the size limit.")
            return json.loads(body)
        except TimeoutError as exc:
            raise RequestTimeout("Foundry Local request timed out.") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise RuntimeUnavailable("Foundry Local could not be reached on loopback.") from exc
        except (ValueError, UnicodeError, RecursionError) as exc:
            raise InvalidResponse("Foundry Local returned invalid JSON.") from exc
        finally:
            connection.close()

    def check(self):
        try:
            loaded = self._request("/openai/loadedmodels")
        except EndpointUnavailable:
            # The embedded SDK's REST server lists unversioned IDs at /v1/models.
            response = self._request("/v1/models")
            try:
                loaded = [item["id"] for item in response["data"]]
            except (KeyError, TypeError) as exc:
                raise InvalidResponse("Foundry Local returned an invalid model list.") from exc
            name, _, revision = self.model_id.rpartition(":")
            expected = {self.model_id, name} if revision.isdecimal() else {self.model_id}
        else:
            expected = {self.model_id}
        if not isinstance(loaded, list) or any(not isinstance(item, str) for item in loaded):
            raise InvalidResponse("Foundry Local returned an invalid model list.")
        if not self.model_id or not expected.intersection(loaded):
            raise ModelUnavailable("Set WINTRACE_FOUNDRY_MODEL to the exact locally loaded model ID.")

    def complete(self, messages, *, max_tokens=650):
        self.check()
        start = perf_counter()
        result = self._request("/v1/chat/completions", {
            "model": self.model_id, "messages": messages,
            "temperature": 0, "max_tokens": max_tokens, "stream": False,
        })
        try:
            choice = result["choices"][0]
            content = choice["message"]["content"]
            model_id = result["model"]
            finish_reason = choice["finish_reason"]
            if (not isinstance(content, str) or not content.strip()
                    or model_id != self.model_id or not isinstance(finish_reason, str)):
                raise ValueError
        except (KeyError, TypeError, IndexError, ValueError) as exc:
            raise InvalidResponse("Foundry Local returned an incomplete or unexpected completion.") from exc
        return Completion(content, model_id, perf_counter() - start, finish_reason)
