"""Read SCC_TT rotating receipt logs without importing them into SQLite."""
import os
import stat
from pathlib import Path

from fastapi import HTTPException


def _newest_lines(stream):
    # Read backwards so an unfiltered request only touches the last few blocks.
    position = stream.seek(0, os.SEEK_END)
    carry = b""
    while position:
        size = min(65536, position)
        position -= size
        stream.seek(position)
        parts = (stream.read(size) + carry).split(b"\n")
        carry = parts[0][:4096]
        for line in reversed(parts[1:]):
            if line:
                yield line[:4096].decode("utf-8", "replace").rstrip("\r")
    if carry:
        yield carry.decode("utf-8", "replace").rstrip("\r")


def read_receipts(db_path, backup, limit, q, failed):
    default_dir = Path(db_path).expanduser().absolute().parent.parent / "logs"
    directory = Path(os.getenv("MSOC_LOG_DIR") or default_dir).expanduser()
    name = "msoc.log" if backup == 0 else f"msoc.log.{backup}"
    path = directory / name
    keyword = q.strip().casefold()
    rows = []
    try:
        # Linux deployment: never follow a log file symlink or wait on a FIFO.
        def opener(filename, flags):
            return os.open(filename, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

        with open(path, "rb", opener=opener) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise HTTPException(400, "接收日志必须是普通文件")
            for line in _newest_lines(stream):
                if failed and not line.startswith(("WARNING ", "ERROR ", "CRITICAL ")):
                    continue
                if keyword and keyword not in line.casefold():
                    continue
                rows.append(line)
                if len(rows) == limit:
                    break
    except FileNotFoundError:
        raise HTTPException(404, f"未找到 {path}，请检查 SCC_TT 是否已生成该日志")
    except PermissionError:
        raise HTTPException(403, f"当前服务账号无权读取 {path}")
    except OSError:
        raise HTTPException(400, f"无法读取 {path}，请检查日志路径及文件类型")
    return {"path": str(path), "lines": rows}
