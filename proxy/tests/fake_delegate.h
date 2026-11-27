// Test delegate interface with 8 virtual slots, like TencentGME.dll's audio delegates:
// slot 0 destructor, slots 1-3 test arguments, slot 4 receive frame, slot 6 send frame.
// Unimplemented slots return 0, which MSVC compiles to `xor eax,eax; ret`, the same stub
// shape the proxy uses to tell send and receive delegates apart.
#pragma once

struct FakeFrameInfo {
    int bytes;
    int samplesTimesChannels;
};
struct FakeFormat {
    int rate, channels, bits;
};

class IFakeDelegate {
public:
    virtual ~IFakeDelegate() {}
    virtual int OnA(int) { return 0; }
    virtual int OnB(const char*, int) { return 0; }
    // slot 3; pointer-sized so it can also carry OnReceiving(openID, pcm, bytes, rate)
    virtual int OnC(long long, long long, long long, long long, long long, long long) { return 0; }
    virtual int Recv(short*, int, int, int) { return 0; }             // slot 4
    virtual int Pad5() { return 0; }
    virtual int Send(short*, FakeFrameInfo*, FakeFormat*) { return 0; }  // slot 6
    virtual int Pad7() { return 0; }
};
