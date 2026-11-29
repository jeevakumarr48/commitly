from dataclasses import dataclass

from fastapi import Query


@dataclass
class Pagination:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def pagination(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=200)) -> Pagination:
    return Pagination(page, page_size)


def current_actor() -> str:
    # MVP: single local operator. Token-based roles are added in the governance phase.
    return "local-admin"
