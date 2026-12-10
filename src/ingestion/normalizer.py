import os
from typing import Optional

from src.ingestion.schema import NormalizedLog
from src.ingestion.parsers.nginx_parser import NginxParser
from src.ingestion.parsers.apache_parser import ApacheParser
from src.ingestion.parsers.base import BaseParser


class Normalizer:
    def __init__(self):
        self._parsers: dict[str, BaseParser] = {
            "nginx": NginxParser(),
            "apache": ApacheParser(),
        }

    def detect_source(self, sample_lines: list[str]) -> str:
        """
        Auto-detect log source from content.

        Nginx "combined" is structurally identical to Apache "Combined", so the
        content cannot tell the two servers apart. The first sample line that
        either parser accepts decides, and Nginx (the deployment target) wins
        unless the Apache parser recovers fields Nginx loses: its pattern also
        tolerates repeated spaces or tabs before Referer and User-Agent, where
        the Nginx pattern stops early and drops both. Set LOG_SOURCE=apache to
        force the Apache parser.
        """
        for line in sample_lines:
            line = line.strip()
            if not line:
                continue
            as_nginx = self._parsers["nginx"].parse(line)
            as_apache = self._parsers["apache"].parse(line)
            if as_nginx is None and as_apache is None:
                continue
            if as_nginx is None:
                return "apache"
            if as_apache is not None and (
                (as_apache.referer, as_apache.user_agent)
                != (as_nginx.referer, as_nginx.user_agent)
            ):
                return "apache"
            return "nginx"

        return "nginx"  # fallback

    def parse_file(
        self,
        filepath: str,
        source: Optional[str] = None,
        max_lines: Optional[int] = None,
    ) -> list[NormalizedLog]:
        """
        Parse entire log file
        """
        if not os.path.isfile(filepath):
            raise FileNotFoundError(f"Log file not found: {filepath}")

        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            if source is None:
                sample = []
                for i, line in enumerate(f):
                    sample.append(line)
                    if i >= 10:
                        break
                source = self.detect_source(sample)
                f.seek(0)

            parser = self._parsers.get(source)
            if parser is None:
                raise ValueError(f"Unsupported log source: {source}")

            results: list[NormalizedLog] = []
            for i, line in enumerate(f):
                if max_lines is not None and len(results) >= max_lines:
                    break
                parsed = parser.parse(line)
                if parsed is not None:
                    results.append(parsed)

        return results

    def parse_line(
        self, line: str, source: str = "nginx"
    ) -> NormalizedLog | None:
        """
        Parse 1 line
        """
        parser = self._parsers.get(source)
        if parser is None:
            raise ValueError(f"Unsupported log source: {source}")
        return parser.parse(line)

    def parse_lines(
        self, lines: list[str], source: Optional[str] = None
    ) -> list[NormalizedLog]:
        """
        Parse list of lines
        """
        if source is None:
            source = self.detect_source(lines[:10])

        parser = self._parsers.get(source)
        if parser is None:
            raise ValueError(f"Unsupported log source: {source}")

        return parser.parse_many(lines)
