from mitmproxy import http


REAL_UPDATE_XML = '''<?xml version="1.0" ?>
<update_data_list>
	<region id="uk">
		<force_update>
			<system auto_update_version="00.00" sdk_version="13.60.00.07-00.00.00.0.1" upd_version="13.60.00.00">
				<conditional_requirement auto_update_version="00.00" id="PPSA13801" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA13802" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA13803" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA13804" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA08030" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA10664" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA10665" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA10666" sdk_version="10.01.00.00-00.00.00.0.1" type="title" upd_version="10.01.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA30803" sdk_version="12.70.00.00-00.00.00.0.1" type="title" upd_version="12.70.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA31246" sdk_version="12.70.00.00-00.00.00.0.1" type="title" upd_version="12.70.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA31247" sdk_version="12.70.00.00-00.00.00.0.1" type="title" upd_version="12.70.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA25286" sdk_version="13.00.00.39-00.00.00.0.1" type="title" upd_version="13.00.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA01547" sdk_version="14.22.00.00-00.00.00.0.1" type="title" upd_version="14.22.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA29660" sdk_version="14.22.00.00-00.00.00.0.1" type="title" upd_version="14.22.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA38500" sdk_version="14.22.00.00-00.00.00.0.1" type="title" upd_version="14.22.00.00"/>
				<conditional_requirement auto_update_version="00.00" id="PPSA40076" sdk_version="14.22.00.00-00.00.00.0.1" type="title" upd_version="14.22.00.00"/>
			</system>
		</force_update>
		<system_pup auto_update_version="00.00" label="26.07-14.22.00.00-00.00.00.0.1" sdk_version="14.22.00.00-00.00.00.0.1" upd_version="14.22.00.00">
			<update_data update_type="full">
				<image size="1266091008">http://duk01.ps5.update.playstation.net/update/ps5/official/tJMRE80IbXnE9YuG0jzTXgKEjIMoabr6/image/2026_1027/sys_b0d5818d5ce26e2537d1e2febaebd9a3bef1bb1cf8e9898ddf099773706a810b/PS5UPDATE.PUP?dest=uk</image>
			</update_data>
		</system_pup>
		<finished_test_list>
			<finished_test auto_update_version="00.00" sdk_version="14.00.00.00-00.00.00.1.1" upd_version="14.00.00.00"/>
			<finished_test auto_update_version="00.00" sdk_version="14.00.00.00-00.00.00.2.1" upd_version="14.00.00.00"/>
		</finished_test_list>
	</region>
</update_data_list>'''


def request(flow: http.HTTPFlow) -> None:
    host = flow.request.pretty_host.lower()
    path = flow.request.path

    if host == "ena.net.playstation.net" and "/netstart/icst" in path:
        flow.response = http.Response.make(200, b"Success")
        print("[SPOOF] icst -> Success")
        return

    if host == "fuk01.ps5.update.playstation.net" and "updatelist.xml" in path:
        region = "uk"
        parts = path.split("/")
        for index, part in enumerate(parts):
            if part == "list" and index + 1 < len(parts):
                region = parts[index + 1]
                break

        body = REAL_UPDATE_XML.replace(
            '26.07-14.22.00.00-00.00.00.0.1',
            '13.60-00.00.07.00-00.00.00.0.1',
        ).replace(
            'sdk_version="14.22.00.00-00.00.00.0.1" upd_version="14.22.00.00"',
            'sdk_version="13.60.00.07-00.00.00.0.1" upd_version="13.60.00.00"',
            1,
        ).replace(
            '1266091008',
            '0',
        ).replace(
            'http://duk01.ps5.update.playstation.net/update/ps5/official/tJMRE80IbXnE9YuG0jzTXgKEjIMoabr6/image/2026_1027/sys_b0d5818d5ce26e2537d1e2febaebd9a3bef1bb1cf8e9898ddf099773706a810b/PS5UPDATE.PUP?dest=uk',
            f'http://192.168.0.111:8080/fake_update.pup?dest={region}',
        ).replace(
            '<region id="uk">',
            f'<region id="{region}">',
            1,
        )
        flow.response = http.Response.make(
            200,
            body.encode(),
            {"Content-Type": "application/xml"},
        )
        print(f"[SPOOF] updatelist.xml -> PS5 13.60.00.07 ({region})")
        return

    if "fake_update.pup" in path:
        flow.response = http.Response.make(
            200,
            b"",
            {"Content-Type": "application/octet-stream", "Content-Length": "0"},
        )
        print("[SPOOF] fake_update.pup -> empty 200")
