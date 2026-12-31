import json
import os
from io import BytesIO

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from openpyxl import Workbook, load_workbook
from sqlalchemy import create_engine

os.environ.setdefault("API_TOKEN", "test-only")
from app import core, mde_query as m
from app import inventory as inv


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + str(tmp_path / "inventory.db"))
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(m, "engine", engine)
    yield
    engine.dispose()


def upload(source, *rows):
    wb = Workbook()
    ws = wb.active
    fields = list(dict.fromkeys(inv.HEADERS[source] + [k for row in rows for k in row]))
    ws.append(fields)
    for row in rows:
        ws.append([row.get(k) for k in fields])
    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    return inv.upload(source, inv.UploadFile(buf))


def server(name, ip, **kwargs):
    return dict(Instance_Name=name, Private_IP=ip, Project="APS", **kwargs)


def refresh(monkeypatch, ip):
    m.save_asset_config(m.AssetQueryConfigIn(query="DeviceInfo"))
    monkeypatch.setattr(
        m,
        "_hunting_query",
        lambda q: dict(
            schema=[dict(name=k) for k in m.ASSET_FIELDS],
            rows=[
                dict(
                    DeviceName="Src01.example", DeviceId="1", IPAddresses=[ip], OSPlatform="WindowsServer"
                )
            ],
        ),
    )
    m.refresh_assets()


def confirm(action):
    ids = [r["id"] for r in inv.listing(view="pending")["rows"]]
    inv.confirm(inv.Decision(ids=ids, action=action))


def test_fusion_dr_return_and_search(monkeypatch):
    refresh(monkeypatch, "10.0.0.1")
    aid = inv.listing()["rows"][0]["id"]
    upload("CN", server(" SRC01 ", "10.0.0.2"))
    refresh(monkeypatch, "10.0.0.3")
    assert inv.meta()["pending"] == 0
    assert inv.listing()["rows"][0]["ips"] == "10.0.0.2, 10.0.0.3"
    for _ in range(2):
        upload("CN", server("src01", "10.0.0.4"))
    assert inv.meta()["pending"] == 1
    assert inv.listing(keyword="10.0.0.2")["rows"][0]["id"] == aid
    confirm("DR切换")
    assert inv.listing()["rows"][0]["production"] == "10.0.0.2"
    upload("CN", server("SRC01", "10.0.0.2"))
    confirm("DR回切")
    assert inv.listing()["rows"][0]["dr"] == "正常"
    assert len(inv.detail(aid)["ips"]) == 3
    assert len(inv.detail(aid)["rows"]) == 2
    upload("CN", server("other", "10.0.0.5"))
    assert inv.listing(keyword="src01")["rows"][0]["status"] == "在线"


def test_sources_exemption_offline_restore_and_export(monkeypatch):
    refresh(monkeypatch, "10.0.0.1")
    m.save_asset_config(m.AssetQueryConfigIn(rules=[dict(name="PC", pattern="^src", skip_dr=True)]))
    assert m.get_asset_config()["data"]["query"] == "DeviceInfo"
    upload("Global", server("src02", "10.0.0.2", Function_Group="SCCTW", state="stopped"))
    upload("Global", server("src02", "10.0.0.7", Function_Group="SCCTW", state="stopped"))
    upload("网络设备", {"city": "杭州", "system name": "FW01", "ip_address": "192.168.1.1"})
    upload("FQDN", {"fqdn/ip": "example.org", "port1": 443, "port10": 80})
    assert inv.meta()["pending"] == 0
    assert inv.listing()["total"] == 4
    assert inv.listing(keyword="example.org")["rows"][0]["ports"] == "443,80"
    f = json.dumps(dict(sources=["Global"], region=["TW"], category=["PC"], status=["关机"]))
    assert inv.listing(filters=f)["total"] == 1
    assert len(list(load_workbook(BytesIO(inv.listing(filters=f, export=True).body)).active.values)) == 2
    with pytest.raises(HTTPException):
        upload("Global")
    assert inv.listing(filters=f)["total"] == 1
    assert upload("Global", server("other", "10.0.0.9"))["下线"] == 1
    assert inv.listing(keyword="src02")["rows"][0]["status"] == "下线"
    assert upload("Global", server("src02", "10.0.0.7"))["恢复"] == 1


def test_conflict_unnamed_and_atomic_bulk(monkeypatch):
    refresh(monkeypatch, "10.0.0.1")
    for i in (2, 3):
        upload(
            "CN",
            server("SRC01", "10.0.1." + str(i), Operation_System="Linux"),
            server("srv", "10.0.2." + str(i)),
            server("", "10.0.3.2"),
        )
    assert inv.listing()["total"] == 4
    assert inv.meta()["pending"] == 2
    with pytest.raises(HTTPException):
        confirm("DR回切")
    assert inv.meta()["pending"] == 2
    confirm("普通变更")
    assert inv.meta()["pending"] == 0


def test_auth_and_default_page():
    app = FastAPI()
    app.include_router(m.router)
    client = TestClient(app)
    url = "/api/v1/mde/inventory/list"
    assert client.get(url).status_code == 401
    upload("CN", *[server("s" + str(i), "10.0.0." + str(i)) for i in range(25)])
    data = client.get(url, headers={"Authorization": "Bearer " + os.environ["API_TOKEN"]}).json()
    assert data["total"] == 25 and len(data["rows"]) == 20


def test_duplicates_keep_separate_ids_and_no_reclassify_on_confirm(monkeypatch):
    a = server("shared", "10.0.0.1")
    b = server("shared", "10.0.0.2")
    upload("CN", a)
    upload("CN", a, b)
    assert inv.listing()["total"] == 2
    upload("CN", b)
    assert inv.listing()["total"] == 2
    upload("CN", server("shared", "10.0.0.3"))
    assert inv.meta()["pending"] == 1
    monkeypatch.setattr(m, "_compile_asset_rules", lambda rules: pytest.fail("unexpected classification"))
    confirm("普通变更")
    assert inv.meta()["pending"] == 0


def test_same_mde_name_is_not_an_identity(monkeypatch):
    m.save_asset_config(m.AssetQueryConfigIn(query="DeviceInfo"))
    devices = [
        dict(DeviceName="我的小电视.local", DeviceId=k, IPAddresses=["192.168.1." + k])
        for k in ("2", "3")
    ]
    monkeypatch.setattr(
        m, "_hunting_query", lambda q: dict(schema=[dict(name=k) for k in m.ASSET_FIELDS], rows=devices)
    )
    m.refresh_assets()
    first = inv.listing()["rows"]
    assert len(first) == 2 and all(r["name"] == "我的小电视" and "conflict" not in r for r in first)
    devices.reverse()
    m.refresh_assets()
    assert {r["id"]: r["ips"] for r in inv.listing()["rows"]} == {r["id"]: r["ips"] for r in first}
    devices[:] = [dict(DeviceName="我的小电视.local", DeviceId="4", IPAddresses=["192.168.1.4"])]
    m.refresh_assets()
    assert inv.listing()["total"] == 3
    assert inv.meta()["pending"] == 0
    assert "同名冲突" not in next(load_workbook(BytesIO(inv.listing(export=True).body)).active.values)


def test_wide_columns_and_ordered_export(monkeypatch):
    refresh(monkeypatch, "10.0.0.3")
    upload("CN", server("src01", "10.0.0.1", Operation_System="Windows", CPU=4, **{"Memory(GB)": 8}))
    upload("Global", server("src02", "10.0.0.2", SID="123"))
    upload("网络设备", {"city": "杭州", "system name": "FW01", "ip_address": "192.168.1.1"})
    upload("FQDN", {"fqdn/ip": "example.org", "port1": 443, "port10": 80})
    monkeypatch.setattr(m, "_hunting_query", lambda q: pytest.fail("live query"))
    result = inv.listing()
    rows = {r["name"]: r for r in result["rows"]}
    assert len(rows) == 4
    assert rows["src01"]["cloud_Memory(GB)"] == "8"
    assert rows["src01"]["cloud_Operating_System"] == "Windows"
    assert rows["src01"]["mde_DeviceName"] == "Src01.example"
    assert rows["src02"]["cloud_SID"] == "123"
    assert rows["fw01"]["net_city"] == "杭州"
    assert rows["example.org"]["service_port10"] == "80"
    only = inv.listing(keyword="src01", export=True, visible="cloud_CPU,name")
    assert list(load_workbook(BytesIO(only.body)).active.values) == [
        ("CPU", "设备名称 / 服务"),
        ("4", "src01"),
    ]
    assert list(next(load_workbook(BytesIO(inv.listing(export=True).body)).active.values)) == list(
        result["columns"].values()
    )


def test_clear_events_keeps_inventory_ip_and_pending():
    upload("CN", *[server("srv" + str(i), "10.1.1." + str(i)) for i in range(25)])
    upload("CN", server("srv1", "10.1.2.1"))
    before = inv.listing(keyword="10.1.1.1")["rows"]
    total = inv.listing(view="events")["total"]
    assert total > 20
    client = TestClient(FastAPI())
    client.app.include_router(m.router)
    url = "/api/v1/mde/inventory/events/clear"
    assert client.post(url).status_code == 401
    assert client.post(url, headers={"Authorization": "Bearer " + os.environ["API_TOKEN"]}).json() == {
        "count": total
    }
    assert inv.listing(view="events")["total"] == 0
    assert inv.listing(view="events", keyword="srv")["total"] == 0
    assert inv.clear_events()["count"] == 0
    assert inv.listing(keyword="10.1.1.1")["rows"] == before
    assert inv.listing(view="pending")["total"] == 1
    confirm("DR切换")
    upload("CN", server("srv1", "10.1.2.1", CPU=8))
    assert inv.listing(view="events")["total"] == 1
    assert inv.listing(keyword="10.1.2.1")["rows"][0]["dr"] == "灾备中"


@pytest.mark.parametrize(
    "source,encoding,header,line,keyword",
    [
        (
            "CN",
            "utf-8-sig",
            "CSP,Location,Instance_Name,Private_IP,Project,Function_Group,state",
            'AWS,北京,S01,10.0.0.1,"财务,研发",CN,running',
            "财务,研发",
        ),
        (
            "Global",
            "utf-8",
            "CSP,Location,Instance_Name,Private_IP,Project,Function_Group,state,SID",
            'AWS,HK,S02,10.0.0.2,"第一行\n第二行",SCCHK,running,0012',
            "0012",
        ),
        ("网络设备", "gbk", "city;ip_address;system name", "杭州;10.0.0.3;FW01", "杭州"),
        (
            "FQDN",
            "utf-16",
            "region\tteam\towner\tfqdn/ip\tport1",
            "CN\tCAS\t张三\texample.org\t443",
            "张三",
        ),
    ],
)
def test_csv_upload(source, encoding, header, line, keyword):
    app = FastAPI()
    app.include_router(m.router)
    payload = (header + "\r\n" + line + "\r\n\r\n").encode(encoding)
    response = TestClient(app).post(
        "/api/v1/mde/inventory/import/" + source,
        files={"file": ("inventory.CSV", payload, "text/csv")},
        headers={"Authorization": "Bearer " + os.environ["API_TOKEN"]},
    )
    assert response.status_code == 200, response.text
    assert response.json()["新增"] == 1
    assert inv.listing(keyword=keyword)["total"] == 1


def test_csv_validation_before_snapshot_replacement():
    upload("网络设备", {"city": "杭州", "ip_address": "10.0.0.1", "system name": "fw01"})
    header = b"city,ip_address,system name\n"
    for bad in (
        b"",
        b"wrong,header\nA,B",
        header,
        header + b"HZ,10.0.0.2,fw02\nHZ,10.0.0.3",
        header + b'HZ,10.0.0.2,"unclosed',
    ):
        with pytest.raises(HTTPException):
            inv.upload("网络设备", inv.UploadFile(BytesIO(bad), filename="bad.csv"))
    assert inv.listing()["rows"][0]["status"] == "在线"
    assert inv.listing()["total"] == 1


def test_shared_ip_merges_all_sources_before_filter_page_and_export(monkeypatch):
    ip = "10.3.0.8"
    refresh(monkeypatch, ip)
    upload("CN", server("c01", ip, Application_Owner="张三", CPU=4))
    upload("Global", server("g01", ip, Application_Owner="李四", SID="123"))
    upload("网络设备", {"city": "杭州", "ip_address": ip, "system name": "FW01"})
    upload(
        "FQDN",
        {"fqdn/ip": ip, "port1": 443, "owner": "王五"},
        {"fqdn/ip": ip, "port1": 80, "owner": "王五"},
    )
    filters = json.dumps(dict(sources=["MDE"], owner="张三"))
    result = inv.listing(size=1, keyword="FW01", filters=filters)
    assert result["total"] == inv.listing()["total"] == 1
    row = result["rows"][0]
    assert set(row["sources"]) == set(inv.SOURCES)
    assert row["ips"] == ip and row["ports"] == "443,80"
    assert row["cloud_CPU"] == "4" and row["cloud_SID"] == "123"
    assert row["net_city"] == "杭州" and row["mde_DeviceId"] == "1"
    assert row["owner"] == "张三, 李四, 王五"
    assert len(inv.detail(row["id"], row["bucket"])["rows"]) == 6
    assert inv.listing(view="raw", source="FQDN")["total"] == 2
    xlsx = inv.listing(export=True, visible="ips,net_city,cloud_SID", filters=filters)
    assert list(load_workbook(BytesIO(xlsx.body)).active.values)[1:] == [(ip, "杭州", "123")]
    upload("CN", server("c01", "10.3.0.9"))
    assert inv.listing()["total"] == 2
    assert inv.meta()["pending"] == 1
    assert inv.listing(keyword="FW01")["rows"][0]["owner"] == "李四, 王五"


def test_shared_ip_no_transitive_merge_and_upgrade(monkeypatch):
    m.save_asset_config(m.AssetQueryConfigIn(query="DeviceInfo"))
    monkeypatch.setattr(
        m,
        "_hunting_query",
        lambda q: dict(
            schema=[dict(name=k) for k in m.ASSET_FIELDS],
            rows=[dict(DeviceName="router", DeviceId="1", IPAddresses=["10.1.2.3", "10.1.2.4"])],
        ),
    )
    m.refresh_assets()
    upload("CN", server("alpha", "10.1.2.3"), server("beta", "10.1.2.4"), server("empty", ""))
    upload("FQDN", {"fqdn/ip": "test.org", "port1": 443})
    with m.engine.begin() as con:
        con.exec_driver_sql("DROP TABLE inv_ip_index")
    result = inv.listing()
    assert result["total"] == 4
    groups = {r["bucket"]: r for r in result["rows"]}
    assert len(groups) == 4
    assert inv.listing(keyword="10.1.2.3")["total"] == 1
    assert groups["10.1.2.3"]["ips"] == "10.1.2.3"
    assert "beta" not in groups["10.1.2.3"]["name"]
    assert "alpha" not in groups["10.1.2.4"]["name"]
    assert len(inv.listing(size=1, page=4)["rows"]) == 1


def test_ip_journal_only_deltas_on_shared_address():
    ip = "10.1.2.3"

    def snapshot(owner, cpu):
        upload("CN", server("srv", ip, Application_Owner=owner, CPU=cpu))

    snapshot("A", 4)
    assert inv.ip_history(ip)["total"] == 0
    snapshot("A", 4)
    assert inv.ip_history(ip)["total"] == 0
    upload("网络设备", {"city": "杭州", "system name": "fw", "ip_address": ip})
    snapshot("B", 4)
    snapshot("B", 4)
    log = inv.ip_history(ip)
    assert log["total"] == 2
    assert log["rows"][0]["changes"] == {"应用负责人": [["A"], ["B"]]}
    assert "CPU" not in log["rows"][1]["changes"]
    snapshot("", 8)
    assert inv.ip_history(ip)["rows"][0]["changes"] == {"应用负责人": [["B"], []], "CPU": [["4"], ["8"]]}
    inv.clear_events()
    assert inv.ip_history(ip)["total"] == 3


def test_ip_journal_migration_movement_dr_and_reuse():
    old, new = "10.1.2.3", "10.1.2.4"
    upload("CN", server("a", old, CPU=4))
    with m.engine.begin() as db:
        db.exec_driver_sql("DROP TABLE inv_ip_delta")
        db.exec_driver_sql("DROP TABLE inv_ip_current")
    upload("CN", server("a", old, CPU=8))
    assert inv.ip_history(old)["rows"][0]["changes"] == {"CPU": [["4"], ["8"]]}
    upload("CN", server("a", new, CPU=8))
    for ip in (old, new):
        assert inv.ip_history(ip)["rows"][0]["changes"]["IP 地址 · a"] == [[old], [new]]
    confirm("DR切换")
    assert inv.ip_history(new)["rows"][0]["changes"]["DR 状态"] == [["待确认"], ["灾备中"]]
    upload("CN", server("a", new, CPU=8), server("b", old, CPU=8))
    assert inv.ip_history(new)["total"] == 2
    assert inv.ip_history(old)["rows"][0]["changes"]["设备名称 / 服务"] == [["a"], ["b"]]


def test_ip_journal_order_and_pagination():
    ip = "10.2.0.1"
    for n in range(23):
        upload("CN", server("srv", ip, CPU=n))
    first = inv.ip_history(ip)
    assert len(first["rows"]) == 20 and first["total"] == 22
    assert first["rows"][0]["changes"] == {"CPU": [["21"], ["22"]]}
    assert len(inv.ip_history(ip, 2)["rows"]) == 2


def test_quick_export_limits_and_full_columns(monkeypatch):
    app = FastAPI()
    app.include_router(m.router)
    client = TestClient(app)
    url = "/api/v1/mde/inventory/quick-export"
    assert client.post(url, json={"search":"hello"}).status_code == 401
    client.headers["Authorization"] = "Bearer " + os.environ["API_TOKEN"]
    upload("CN", *[server("srv"+str(i),"10.0.1."+str(i)) for i in range(1,101)])
    upload("网络设备", {"city":"杭州","ip_address":"10.0.1.1","system name":"srv-fw"})
    monkeypatch.setattr(m, "_hunting_query", lambda *_: pytest.fail("unexpected live query"))
    assert client.post(url,json={"search":"  "}).status_code == 422
    assert client.post(url,json={"search":"no-such-name"}).status_code == 204
    result = client.post(url,json={"search":" SRV "})
    assert result.status_code == 200
    rows = list(load_workbook(BytesIO(result.content)).active.values)
    assert len(rows) == 101 and len(rows[0]) == 69
    assert list(rows[0]) == list(inv.LABELS.values())
    assert any("杭州" in row and None in row for row in rows[1:])
    upload("网络设备", {"city":"杭州","ip_address":"10.0.2.1","system name":"srv-fw"})
    assert client.post(url,json={"search":"srv"}).status_code == 413
    assert inv.listing(keyword="srv")["total"] == 101


def test_inventory_bot_is_private_and_manual(monkeypatch):
    from app import inventory_wecom as bot
    app = FastAPI()
    app.include_router(m.router)
    client = TestClient(app)
    url = "/api/v1/mde/inventory/wecom"
    key = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=sample-token"
    sent = []
    monkeypatch.setattr(bot.notifications,"_send_wecom",lambda p,u:sent.append((p,u)) or True)
    assert client.get(url).status_code == 401
    client.headers["Authorization"] = "Bearer " + os.environ["API_TOKEN"]
    assert not client.get(url).json()["configured"]
    assert client.post(url+"/test").status_code == 409
    assert client.put(url,json={"url":"https://example.org/"}).status_code == 422
    assert client.put(url,json={"url":key}).json()=={"configured":True}
    assert "sample-token" not in client.get(url).text
    with m.Session(m.engine) as db:
        assert "sample-token" not in db.get(bot.AssetBot,1).encrypted
    upload("CN", server("s01","10.1.2.3",CPU=0,Detail_Purpose="长文本"*600),
           server("s02","10.1.2.4",Application_Owner="李四"))
    assert client.post(url+"/preview",json={"search":" "}).status_code==422
    assert client.post(url+"/preview",json={"search":"missing"}).status_code==404
    preview=client.post(url+"/preview",json={"search":"10.1.2."}).json()
    assert preview["total"]==2
    assert "CPU：0" in preview["text"] and "公网 IP：" not in preview["text"]
    assert "李四" in preview["text"] and not sent
    payload={"search":"10.1.2.","preview_id":preview["preview_id"]}
    assert client.post(url+"/send",json=payload).status_code==200
    assert len(sent)>1 and all(u==key and len(p["markdown"]["content"].encode())<=4096 for p,u in sent)
    sent.clear()
    client.put(url,json={"url":key+"2"})
    assert client.post(url+"/send",json=payload).status_code==409 and not sent
    assert client.post(url+"/test").status_code==200 and len(sent)==1
    assert client.delete(url).json()=={"configured":False}
    assert client.post(url+"/send",json=payload).status_code==409


def test_mobile_bot_response_is_receipt_only(monkeypatch):
    from app import inventory_wecom as bot

    app = FastAPI()
    app.include_router(m.router)
    client = TestClient(app)
    url = "/api/v1/mde/inventory/wecom/mobile"
    payload = {"search": "研发", "url": "https://example.org/not-used", "size": 999}
    assert client.post(url, json=payload).status_code == 401
    client.headers["Authorization"] = "Bearer " + os.environ["API_TOKEN"]
    assert client.post(url, json=payload).status_code == 409
    key = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=mock-only"
    bot.save(bot.BotConfig(url=key))
    sent = []
    monkeypatch.setattr(bot.notifications, "send_wecom_markdown", lambda text, url: sent.append((text,url)) or True)
    upload("CN", *[server(("srvlimit" if i <= 10 else "srv")+str(i),"10.0.1."+str(i),Application_Owner="研发" if i<=2 else "其他")
                   for i in range(1,12)])
    assert client.post(url, json={"search": "  "}).status_code == 422
    over = client.post(url, json={"search": "srv", "size": 999})
    assert over.status_code == 413 and "10 条" in over.json()["detail"]
    assert not sent
    assert client.post(url, json={"search": "none"}).json() == {"sent": False, "total": 0}
    assert not sent
    assert client.post(url, json=payload).json() == {"sent": True, "total": 2}
    assert len(sent) == 1 and sent[0][1] == key
    assert "srvlimit1" in sent[0][0] and "srvlimit2" in sent[0][0]
    assert client.post(url, json={"search":"limit"}).json() == {"sent": True, "total": 10}
    assert len(sent) == 2 and "资产 10 / 10" in sent[-1][0]
    monkeypatch.setattr(bot.notifications, "send_wecom_markdown", lambda *a, **kw: False)
    assert client.post(url, json=payload).status_code == 502
