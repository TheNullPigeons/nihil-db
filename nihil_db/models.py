from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, false
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Workspace(Base):
    __tablename__ = "workspaces"
    __table_args__ = (UniqueConstraint("name", name="uq_workspace_name"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

    hosts: Mapped[list["Host"]] = relationship(back_populates="workspace", cascade="all,delete")
    services: Mapped[list["Service"]] = relationship(back_populates="workspace", cascade="all,delete")
    notes: Mapped[list["Note"]] = relationship(back_populates="workspace", cascade="all,delete")
    scope: Mapped[list["ScopeEntry"]] = relationship(back_populates="workspace", cascade="all,delete")


class Host(Base):
    __tablename__ = "hosts"
    __table_args__ = (UniqueConstraint("workspace_id", "ip", name="uq_host_workspace_ip"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), nullable=False, index=True)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    operating_system: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mac: Mapped[str | None] = mapped_column(String(64), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="up", nullable=False)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Upper-case, comma-separated like nihil-history's host roles: "DC,ADCS".
    roles: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owned: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

    workspace: Mapped["Workspace"] = relationship(back_populates="hosts")
    services: Mapped[list["Service"]] = relationship(back_populates="host", cascade="all,delete")
    notes: Mapped[list["Note"]] = relationship(back_populates="host", cascade="all,delete")
    tags: Mapped[list["HostTag"]] = relationship(back_populates="host", cascade="all,delete")


class HostTag(Base):
    """A property worth filtering hosts on (smb-signing-off, laps-off, esc8...), as one source last saw it.

    Each tool owns its own rows, so a rescan can take a tag back off without touching another tool's.
    """

    __tablename__ = "host_tags"
    __table_args__ = (
        UniqueConstraint("host_id", "tag", "source", name="uq_host_tag_source"),
        Index("ix_host_tags_workspace_tag", "workspace_id", "tag"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), nullable=False)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), nullable=False, index=True)
    tag: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)  # nxc.smb, nmap, bloodhound, certipy, manual
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

    host: Mapped["Host"] = relationship(back_populates="tags")


class Service(Base):
    __tablename__ = "services"
    __table_args__ = (UniqueConstraint("host_id", "port", "protocol", name="uq_service_host_port_proto"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), nullable=False, index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), default="tcp", nullable=False)
    name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="open", nullable=False)
    banner: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    # Bumped by every import that finds it again: what a rescan no longer sees keeps an old value.
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=True)

    workspace: Mapped["Workspace"] = relationship(back_populates="services")
    host: Mapped["Host"] = relationship(back_populates="services")
    notes: Mapped[list["Note"]] = relationship(back_populates="service", cascade="all,delete")


class Note(Base):
    """Free-form finding on a host or one of its services (e.g. an nmap NSE script output)."""

    __tablename__ = "notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), nullable=False, index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id"), nullable=False, index=True)
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id"), nullable=True, index=True)
    ntype: Mapped[str] = mapped_column(String(128), nullable=False)  # e.g. "nmap.http-title", "manual"
    data: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)  # one of services.SEVERITIES
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)
    # Bumped by every import that finds it again: what a rescan no longer sees keeps an old value.
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=True)

    workspace: Mapped["Workspace"] = relationship(back_populates="notes")
    host: Mapped["Host"] = relationship(back_populates="notes")
    service: Mapped["Service | None"] = relationship(back_populates="notes")


class ScopeEntry(Base):
    """A network the engagement covers, or (exclude=True) one it must not touch."""

    __tablename__ = "scope"
    __table_args__ = (UniqueConstraint("workspace_id", "network", name="uq_scope_workspace_network"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workspace_id: Mapped[int] = mapped_column(ForeignKey("workspaces.id"), nullable=False, index=True)
    network: Mapped[str] = mapped_column(String(64), nullable=False)  # normalized CIDR
    exclude: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, nullable=False)

    workspace: Mapped["Workspace"] = relationship(back_populates="scope")
