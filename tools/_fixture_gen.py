import os, pathlib, shutil
root = pathlib.Path("/tmp/nxfix/root")
if root.exists():
    shutil.rmtree(root)
for d in ("sub1/deep", "sub2/extra", "orphan"):
    (root / d).mkdir(parents=True, exist_ok=True)
(root / "index.html").write_text(
    "<html><head><title>Home</title></head><body><h1>home</h1>"
    "<a href=\"/sub1/\">s1</a><a href=\"/sub2/page.html\">s2</a></body></html>")
(root / "sub1/index.html").write_text(
    "<html><head><title>Sub One</title></head><body><h1>sub1</h1><div id='app'></div>"
    "<script>setTimeout(()=>{document.getElementById('app').innerHTML="
    "'<a href=\"/sub1/deep/page.html\">deep</a>"
    "<a href=\"/sub2/page.html\">back</a>"
    "<a href=\"/sub2/extra/page.html\">extra</a>';},300);</script></body></html>")
(root / "sub2/page.html").write_text(
    "<html><head><title>Sub Two</title></head><body><a href='/sub2/extra/page.html'>extra</a></body></html>")
(root / "sub1/deep/page.html").write_text(
    "<html><head><title>Deep</title></head><body><a href='/'>home</a></body></html>")
(root / "sub2/extra/page.html").write_text(
    "<html><head><title>Extra</title></head><body><a href='/sub2/page.html'>two</a></body></html>")
# Not linked from anywhere: only the followed browser can discover these.
(root / "orphan/index.html").write_text(
    "<html><head><title>Orphan</title></head><body><a href='/orphan/only.html'>only</a></body></html>")
(root / "orphan/only.html").write_text(
    "<html><head><title>Orphan Only</title></head><body><a href='/'>home</a></body></html>")
print("fixture written:", root)
