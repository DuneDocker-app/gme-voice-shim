// Token-hint parsing (relay.cpp ParseTokenHints) against tokens made by the selfhost repo's
// runtime/voice-relay/authbuffer/gen_vectors.c (fixed clock and nonce, test key), so the shim
// reads exactly what the Director's replacement library writes. Exit code 0 = all passed.
#include <stdio.h>
#include <string.h>

#include "../src/relay.h"

struct Case {
    const char* name;
    const char* hex;
    const char* want;
};

static const Case kCases[] = {
    {"all-hints",
     "44565432692914E0692A666000000007A0A1A2A3A4A5A6A70531333632381162675F315F446565704465736572745F31002A0111766F69"
     "63652E6578616D706C652E6E657402024E2003040000C35004040000FA00050100060200034D4A5066007D23716719FC183A614767",
     "v2=1 host=voice.example.net port=20000 range=50000 bitrate=64000 enabled=0 min=3"},
    {"default-hints",
     "44565432692914E0692A66603B9ACA01A0A1A2A3A4A5A6A7053130303035257368333732653038343837353336326565356B726C717579"
     "5F305F537572766976616C5F31001302024D4E030400002710040400005DC0050101FC6B5E74D8E3BDCB49EF34B1DEC91170",
     "v2=1 host= port=19790 range=10000 bitrate=24000 enabled=1 min=0"},
    {"no-conf",
     "44565432692914E0692A66603B9ACA01A0A1A2A3A4A5A6A7053130303035257368333732653038343837353336326565356B726C717579"
     "5F305F537572766976616C5F310000B1BB2F66483ECEDCFD7A8FB3E5EE4469",
     "v2=1 host= port=0 range=0 bitrate=0 enabled=-1 min=0"},
    {"stock TEA token",
     "2C8A8E1448792E78275C15607F0D372CEBAB9463B81D7341D77AE0C2058F83B94AEE5CBC6D301167",
     "v2=0 host= port=0 range=0 bitrate=0 enabled=-1 min=0"},
    {"truncated v2",
     "44565432692914E0692A66603B9ACA01A0A1A2A3A4A5A6A7053130303035257368333732653038343837353336326565356B726C717579"
     "5F305F537572766976616C5F31001302024D4E030400002710040400005DC0050101FC6B5E74D8E3BDCB49EF34B1DEC911",
     "v2=0 host= port=0 range=0 bitrate=0 enabled=-1 min=0"},
};

int main() {
    int failed = 0;
    for (const Case& c : kCases) {
        char got[256];
        Relay_DescribeTokenHints(c.hex, got, sizeof got);
        bool ok = !strcmp(got, c.want);
        printf("%s %s: %s\n", ok ? "ok  " : "FAIL", c.name, got);
        if (!ok) failed++;
    }
    return failed ? 1 : 0;
}
