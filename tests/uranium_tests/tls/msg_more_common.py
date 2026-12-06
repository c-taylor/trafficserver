#  Licensed to the Apache Software Foundation (ASF) under one
#  or more contributor license agreements.  See the NOTICE file
#  distributed with this work for additional information
#  regarding copyright ownership.  The ASF licenses this file
#  to you under the Apache License, Version 2.0 (the
#  "License"); you may not use this file except in compliance
#  with the License.  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""Origin and ATS helpers shared by the TLS write_msg_more tests."""

from tools.uranium.services import ATS, ATSFactory, OriginServer, ServiceFactory, offset_body


def configure_origin(services: ServiceFactory, objects: dict[str, int], host: str) -> OriginServer:
    """An origin serving each path of @a objects, a cacheable offset_body() its length, for Host @a host."""
    origin = services.origin("origin")
    for path, length in objects.items():
        origin.add_response(
            {"headers": f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n", "body": ""},
            {
                "headers": f"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nCache-Control: max-age=300\r\n\r\n",
                "body": offset_body(length),
            },
        )
    return origin


def configure_ats(ats_factory: ATSFactory, origin: OriginServer, records: dict[str, object], name: str = "ts") -> ATS:
    """An ATS with the default TLS files and @a records, mapping everything to @a origin."""
    ats = ats_factory.create(name, enable_tls=True)
    ats.add_default_ssl_files()
    ats.records.update(records)
    ats.remap_config.add_line(f"map / http://127.0.0.1:{origin.port}/")
    return ats
