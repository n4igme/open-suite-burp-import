# Credits

The Burp Suite project format is undocumented. `BurpProjectReader` was written
from published reverse-engineering notes, not from PortSwigger's code:

- **prub** — https://github.com/parsiya/prub (MIT): the outer header, object
  descriptor tables, framed records and chunked-collection layout.
- **burp2json** — https://github.com/cold-lapwing/burp2json: the Proxy field
  mappings and the object-heap model.

No code from either project is included here; both documented the format, and
this reader is an independent implementation of it. Neither project is
affiliated with this extension or with Open Suite.

Burp Suite is a product of PortSwigger Ltd. This extension is not affiliated
with, endorsed by, or supported by PortSwigger.
