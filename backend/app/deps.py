from dataclasses import dataclass

from fastapi import Query, Request


@dataclass
class Pagination:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def pagination(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200)) -> Pagination:
    return Pagination(page, page_size)


def current_actor(request: Request) -> str:
    """The API key's name when SF_API_KEYS is set (see app.auth); otherwise the single local operator."""
    return getattr(request.state, "actor", None) or "local-admin"
