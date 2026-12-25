"""Read SCC_TT rotating receipt logs without importing them into SQLite."""
import os
import re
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


def read_request_body(db_path, request_id):
    """Read only one previously authenticated SCC_TT payload, never arbitrary paths."""
    if not re.fullmatch(r"[a-f0-9]{32}", request_id):
        raise HTTPException(422, "请求编号格式错误")
    default_dir = Path(db_path).expanduser().absolute().parent.parent / "logs"
    directory = Path(os.getenv("MSOC_LOG_DIR") or default_dir).expanduser()
    path = directory / "msoc_payloads" / (request_id + ".body")

    def opener(filename, flags):
        return os.open(filename, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        with open(path, "rb", opener=opener) as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise HTTPException(400, "请求体必须是普通文件")
            # Enforce the same 50 MiB ceiling as SCC_TT's default receiver.
            body = stream.read(50 * 1024 * 1024 + 1)
            if len(body) > 50 * 1024 * 1024:
                raise HTTPException(413, "请求体超出页面查看上限")
    except FileNotFoundError:
        raise HTTPException(404, "未找到请求体；可能是更新前的历史日志")
    except PermissionError:
        raise HTTPException(403, "SCC_CVE 没有读取 MSOC 请求体的权限")
    except OSError:
        raise HTTPException(400, "请求体文件无法读取")
    return {"request_id": request_id, "body": body.decode("utf-8", "replace"), "bytes": len(body)}
