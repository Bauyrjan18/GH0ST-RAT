import yara,glob
r=yara.compile(filepaths={f:f for f in glob.glob("rules/yara/*.yar")})
print("YARA",yara.__version__)
from pathlib import Path
expected = ["Gh0st_RAT_C2_Magic_Zlib_Frame","Gh0st_RAT_Config_Delimiters_And_Commands","Gh0st_RAT_Persistence_And_Loader_Indicators",None]
samples = [bytes.fromhex("47683073742000000010000000789c"),b"COMMAND_AUDIO COMMAND_WEBCAM TOKEN_LOGIN",b"SVCHOST.DLL RESSDT.SYS",b"ordinary text"]
for sample, name in zip(samples,expected):
    got = [m.rule for m in r.match(data=sample)]
    print(name,got)
    if got != ([name] if name else []):
        raise SystemExit("Unexpected rule result")
p = Path("gh0st_stage2_demo.pcap")
if p.exists() and p.stat().st_size > 24:
    print("Exploratory raw file scan only. Verify packet count separately.",r.match(str(p)))
else:
    print("SKIP capture missing or too small")
