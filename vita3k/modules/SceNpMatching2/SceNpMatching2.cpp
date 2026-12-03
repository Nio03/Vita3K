// Vita3K emulator project
// Copyright (C) 2026 Vita3K team
//
// This program is free software; you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation; either version 2 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

// NP Matching2 through a self-hosted NP server (Settings > Network > NP Server).
//
// The guest calls are answered here and forwarded over TCP to a small server (vita-np-server) that
// keeps rooms and members and relays room messages. Every call and every message is logged with an
// "[M2]" prefix, so the log doubles as a traffic capture.
//
// Callbacks reach the guest from sceNpCheckCallback, on the thread that calls it, after the call
// that started them has returned. The layouts below are the Vita ones (32-bit pointers); the
// signatures of the callbacks were checked against a retail game's code (Uncharted: Fight for
// Fortune): the room event and room message callbacks take no error code.

#include "SceNpMatching2.h"

#include <io/state.h>
#include <kernel/state.h>
#include <mem/functions.h>
#include <np/common.h>
#include <util/log.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
using socket_t = SOCKET;
static constexpr socket_t BAD_SOCKET = INVALID_SOCKET;
static void close_socket(socket_t s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
using socket_t = int;
static constexpr socket_t BAD_SOCKET = -1;
static void close_socket(socket_t s) { close(s); }
#endif

#include <atomic>
#include <cstddef>
#include <cstring>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

// ---------------------------------------------------------------------------------------------
// Guest layouts
// ---------------------------------------------------------------------------------------------

namespace m2 {

using ContextId = uint16_t;
using RequestId = uint32_t;
using MemberId = uint16_t;
using Event = uint16_t;

enum : Event {
    REQUEST_EVENT_GetWorldInfoList = 0x0002,
    REQUEST_EVENT_SetRoomDataExternal = 0x0004,
    REQUEST_EVENT_CreateJoinRoom = 0x0101,
    REQUEST_EVENT_JoinRoom = 0x0102,
    REQUEST_EVENT_LeaveRoom = 0x0103,
    REQUEST_EVENT_SearchRoom = 0x0106,
    REQUEST_EVENT_SendRoomMessage = 0x0108,
    REQUEST_EVENT_SetRoomDataInternal = 0x0109,
    REQUEST_EVENT_GetRoomDataInternal = 0x010a,
    REQUEST_EVENT_SetRoomMemberDataInternal = 0x010b,

    ROOM_EVENT_MemberJoined = 0x1101,
    ROOM_EVENT_MemberLeft = 0x1102,
    ROOM_EVENT_Kickedout = 0x1103,
    ROOM_EVENT_RoomDestroyed = 0x1104,
    ROOM_EVENT_RoomOwnerChanged = 0x1105,

    ROOM_MSG_EVENT_Message = 0x2102,

    CONTEXT_EVENT_StartOver = 0x6f01,
    CONTEXT_EVENT_Start = 0x6f02,
    CONTEXT_EVENT_Stop = 0x6f03,
};

enum : uint8_t {
    EVENT_CAUSE_CONNECTION_ERROR = 7,
    EVENT_CAUSE_CONTEXT_ACTION = 11,
};

enum : uint32_t {
    ERROR_INVALID_ARGUMENT = 0x80550c03,
    ERROR_CONTEXT_NOT_FOUND = 0x80550c0a,
    ERROR_SERVER_NOT_AVAILABLE = 0x80550c1b,
};

struct IntAttr {
    uint16_t id;
    uint8_t padding[2];
    uint32_t num;
};
static_assert(sizeof(IntAttr) == 8);

struct BinAttr {
    uint16_t id;
    uint8_t padding[2];
    Ptr<void> ptr;
    uint32_t size;
};
static_assert(sizeof(BinAttr) == 12);

struct RangeFilter {
    uint32_t startIndex;
    uint32_t max;
};

struct IntSearchFilter {
    uint8_t searchOperator;
    uint8_t padding[3];
    IntAttr attr;
};
static_assert(sizeof(IntSearchFilter) == 12);

struct BinSearchFilter {
    uint8_t searchOperator;
    uint8_t padding[3];
    BinAttr attr;
};
static_assert(sizeof(BinSearchFilter) == 16);

struct Range {
    uint32_t startIndex;
    uint32_t total;
    uint32_t resultCount;
};

struct PresenceOptionData {
    uint8_t data[16];
    uint32_t len;
};
static_assert(sizeof(PresenceOptionData) == 20);

struct Server {
    uint16_t serverId;
    uint8_t status;
    uint8_t padding;
};

struct World {
    Ptr<World> next;
    uint32_t worldId;
    uint32_t numOfLobby;
    uint32_t maxNumOfTotalLobbyMember;
    uint32_t curNumOfTotalLobbyMember;
    uint32_t curNumOfRoom;
    uint32_t curNumOfTotalRoomMember;
    uint8_t withEntitlementId;
    uint8_t entitlementId[32];
    uint8_t padding[3];
};

struct RoomGroup {
    uint8_t groupId;
    uint8_t withPassword;
    uint8_t withLabel;
    uint8_t padding;
    uint8_t label[8];
    uint32_t slotNum;
    uint32_t curGroupMemberNum;
};

struct RoomMemberBinAttrInternal {
    uint64_t updateDate;
    BinAttr data;
    uint8_t padding[4];
};
static_assert(sizeof(RoomMemberBinAttrInternal) == 24);

struct RoomMemberDataInternal {
    Ptr<RoomMemberDataInternal> next;
    np::SceNpId npId;
    uint64_t joinDate;
    uint16_t memberId;
    uint8_t teamId;
    uint8_t padding1;
    Ptr<RoomGroup> roomGroup;
    uint8_t natType;
    uint8_t padding2[3];
    uint32_t flagAttr;
    Ptr<RoomMemberBinAttrInternal> roomMemberBinAttrInternal;
    uint32_t roomMemberBinAttrInternalNum;
};
static_assert(offsetof(RoomMemberDataInternal, npId) == 4);
static_assert(offsetof(RoomMemberDataInternal, joinDate) == 40);
static_assert(offsetof(RoomMemberDataInternal, memberId) == 48);
static_assert(offsetof(RoomMemberDataInternal, roomGroup) == 52);
static_assert(offsetof(RoomMemberDataInternal, flagAttr) == 60);
static_assert(sizeof(RoomMemberDataInternal) == 72);

struct RoomMemberDataInternalList {
    Ptr<RoomMemberDataInternal> members;
    uint32_t membersNum;
    Ptr<RoomMemberDataInternal> me;
    Ptr<RoomMemberDataInternal> owner;
};

struct RoomBinAttrInternal {
    uint64_t updateDate;
    uint16_t updateMemberId;
    uint8_t padding[2];
    BinAttr data;
};
static_assert(sizeof(RoomBinAttrInternal) == 24);

struct RoomDataInternal {
    uint16_t maxSlot;
    uint16_t serverId;
    uint32_t worldId;
    uint64_t lobbyId;
    uint64_t roomId;
    uint64_t passwordSlotMask;
    uint64_t joinedSlotMask;
    uint16_t publicSlotNum;
    uint16_t privateSlotNum;
    uint16_t openPublicSlotNum;
    uint16_t openPrivateSlotNum;
    RoomMemberDataInternalList memberList;
    Ptr<RoomGroup> roomGroup;
    uint32_t roomGroupNum;
    uint32_t flagAttr;
    uint8_t padding[4];
    Ptr<RoomBinAttrInternal> roomBinAttrInternal;
    uint32_t roomBinAttrInternalNum;
};
static_assert(offsetof(RoomDataInternal, roomId) == 16);
static_assert(offsetof(RoomDataInternal, memberList) == 48);
static_assert(offsetof(RoomDataInternal, flagAttr) == 72);
static_assert(offsetof(RoomDataInternal, roomBinAttrInternal) == 80);

struct RoomDataExternal {
    Ptr<RoomDataExternal> next;
    uint16_t maxSlot;
    uint16_t curMemberNum;
    uint16_t serverId;
    uint8_t padding[2];
    uint32_t worldId;
    uint64_t lobbyId;
    uint64_t roomId;
    uint64_t passwordSlotMask;
    uint64_t joinedSlotMask;
    uint16_t publicSlotNum;
    uint16_t privateSlotNum;
    uint16_t openPublicSlotNum;
    uint16_t openPrivateSlotNum;
    Ptr<np::SceNpId> owner;
    uint32_t flagAttr;
    Ptr<RoomGroup> roomGroup;
    uint32_t roomGroupNum;
    Ptr<IntAttr> roomSearchableIntAttrExternal;
    uint32_t roomSearchableIntAttrExternalNum;
    Ptr<BinAttr> roomSearchableBinAttrExternal;
    uint32_t roomSearchableBinAttrExternalNum;
    Ptr<BinAttr> roomBinAttrExternal;
    uint32_t roomBinAttrExternalNum;
};
static_assert(offsetof(RoomDataExternal, roomId) == 24);
static_assert(offsetof(RoomDataExternal, owner) == 56);
static_assert(offsetof(RoomDataExternal, roomSearchableIntAttrExternal) == 72);
static_assert(sizeof(RoomDataExternal) == 96);

struct RequestOptParam {
    Ptr<void> cbFunc;
    Ptr<void> cbFuncArg;
    uint32_t timeout;
    uint16_t appReqId;
    uint8_t padding[2];
};
static_assert(sizeof(RequestOptParam) == 16);

struct GetWorldInfoListRequest {
    uint16_t serverId;
};

struct GetWorldInfoListResponse {
    Ptr<World> world;
    uint32_t worldNum;
};

struct CreateJoinRoomRequest {
    uint32_t worldId;
    uint8_t padding1[4];
    uint64_t lobbyId;
    uint32_t maxSlot;
    uint32_t flagAttr;
    Ptr<BinAttr> roomBinAttrInternal;
    uint32_t roomBinAttrInternalNum;
    Ptr<IntAttr> roomSearchableIntAttrExternal;
    uint32_t roomSearchableIntAttrExternalNum;
    Ptr<BinAttr> roomSearchableBinAttrExternal;
    uint32_t roomSearchableBinAttrExternalNum;
    Ptr<BinAttr> roomBinAttrExternal;
    uint32_t roomBinAttrExternalNum;
    Ptr<void> roomPassword;
    Ptr<void> groupConfig;
    uint32_t groupConfigNum;
    Ptr<uint64_t> passwordSlotMask;
    Ptr<np::SceNpId> allowedUser;
    uint32_t allowedUserNum;
    Ptr<np::SceNpId> blockedUser;
    uint32_t blockedUserNum;
    Ptr<void> joinRoomGroupLabel;
    Ptr<BinAttr> roomMemberBinAttrInternal;
    uint32_t roomMemberBinAttrInternalNum;
    uint8_t teamId;
    uint8_t padding2[3];
    Ptr<void> sigOptParam;
    uint8_t padding3[4];
};
static_assert(offsetof(CreateJoinRoomRequest, maxSlot) == 16);
static_assert(offsetof(CreateJoinRoomRequest, roomSearchableIntAttrExternal) == 32);
static_assert(offsetof(CreateJoinRoomRequest, allowedUser) == 72);
static_assert(offsetof(CreateJoinRoomRequest, roomMemberBinAttrInternal) == 92);
static_assert(offsetof(CreateJoinRoomRequest, teamId) == 100);
static_assert(sizeof(CreateJoinRoomRequest) == 112);

struct CreateJoinRoomResponse {
    Ptr<RoomDataInternal> roomDataInternal;
};

struct JoinRoomRequest {
    uint64_t roomId;
    Ptr<void> roomPassword;
    Ptr<void> joinRoomGroupLabel;
    Ptr<BinAttr> roomMemberBinAttrInternal;
    uint32_t roomMemberBinAttrInternalNum;
    PresenceOptionData optData;
    uint8_t teamId;
    uint8_t padding[3];
    Ptr<np::SceNpId> blockedUser;
    uint32_t blockedUserNum;
};
static_assert(offsetof(JoinRoomRequest, optData) == 24);
static_assert(offsetof(JoinRoomRequest, teamId) == 44);
static_assert(sizeof(JoinRoomRequest) == 56);

struct LeaveRoomRequest {
    uint64_t roomId;
    PresenceOptionData optData;
    uint8_t padding[4];
};
static_assert(sizeof(LeaveRoomRequest) == 32);

struct LeaveRoomResponse {
    uint64_t roomId;
};

struct SearchRoomRequest {
    int32_t option;
    uint32_t worldId;
    uint64_t lobbyId;
    RangeFilter rangeFilter;
    uint32_t flagFilter;
    uint32_t flagAttr;
    Ptr<IntSearchFilter> intFilter;
    uint32_t intFilterNum;
    Ptr<BinSearchFilter> binFilter;
    uint32_t binFilterNum;
    Ptr<uint16_t> attrId;
    uint32_t attrIdNum;
};
static_assert(offsetof(SearchRoomRequest, rangeFilter) == 16);
static_assert(offsetof(SearchRoomRequest, intFilter) == 32);
static_assert(sizeof(SearchRoomRequest) == 56);

struct SearchRoomResponse {
    Range range;
    Ptr<RoomDataExternal> roomDataExternal;
};

union RoomMessageDestination {
    uint16_t unicastTarget;
    struct {
        Ptr<uint16_t> memberId;
        uint32_t memberIdNum;
    } multicastTarget;
    uint8_t multicastTargetTeamId;
};
static_assert(sizeof(RoomMessageDestination) == 8);

struct SendRoomMessageRequest {
    uint64_t roomId;
    uint8_t castType;
    uint8_t padding[3];
    RoomMessageDestination dst;
    Ptr<const void> msg;
    uint32_t msgLen;
    int32_t option;
};
static_assert(offsetof(SendRoomMessageRequest, dst) == 12);
static_assert(offsetof(SendRoomMessageRequest, msg) == 20);
static_assert(sizeof(SendRoomMessageRequest) == 32);

struct SetRoomDataExternalRequest {
    uint64_t roomId;
    Ptr<IntAttr> roomSearchableIntAttrExternal;
    uint32_t roomSearchableIntAttrExternalNum;
    Ptr<BinAttr> roomSearchableBinAttrExternal;
    uint32_t roomSearchableBinAttrExternalNum;
    Ptr<BinAttr> roomBinAttrExternal;
    uint32_t roomBinAttrExternalNum;
};

struct RoomMemberUpdateInfo {
    Ptr<RoomMemberDataInternal> roomMemberDataInternal;
    uint8_t eventCause;
    uint8_t padding[3];
    PresenceOptionData optData;
};

struct RoomOwnerUpdateInfo {
    uint16_t prevOwner;
    uint16_t newOwner;
    uint8_t eventCause;
    uint8_t padding[3];
    Ptr<void> roomPassword;
    PresenceOptionData optData;
};

struct RoomUpdateInfo {
    uint8_t eventCause;
    uint8_t padding[3];
    int32_t errorCode;
    PresenceOptionData optData;
};

struct RoomMessageInfo {
    uint8_t filtered;
    uint8_t castType;
    uint8_t padding[2];
    Ptr<RoomMessageDestination> dst;
    Ptr<np::SceNpId> srcMember;
    Ptr<const void> msg;
    uint32_t msgLen;
};
static_assert(sizeof(RoomMessageInfo) == 20);

} // namespace m2

// ---------------------------------------------------------------------------------------------
// Wire format shared with server/np_server.py: frame = u32 length, u8 type, payload (little-endian)
// ---------------------------------------------------------------------------------------------

namespace {

enum MsgType : uint8_t {
    C_HELLO = 1,
    C_CREATE_JOIN_ROOM = 2,
    C_SEARCH_ROOM = 3,
    C_JOIN_ROOM = 4,
    C_LEAVE_ROOM = 5,
    C_SEND_ROOM_MESSAGE = 6,
    C_SET_ROOM_DATA_EXTERNAL = 7,

    S_HELLO = 100,
    S_RESPONSE = 101,
    S_ROOM_EVENT = 102,
    S_ROOM_MESSAGE = 103,
};

struct Writer {
    std::vector<uint8_t> b;
    void raw(const void *p, size_t n) {
        const auto *c = static_cast<const uint8_t *>(p);
        b.insert(b.end(), c, c + n);
    }
    void u8(uint8_t v) { raw(&v, 1); }
    void u16(uint16_t v) { raw(&v, 2); }
    void u32(uint32_t v) { raw(&v, 4); }
    void i32(int32_t v) { raw(&v, 4); }
    void u64(uint64_t v) { raw(&v, 8); }
    void bytes(const void *p, uint32_t n) {
        u32(n);
        if (n)
            raw(p, n);
    }
    void str(const std::string &s) { bytes(s.data(), static_cast<uint32_t>(s.size())); }
};

struct Reader {
    const uint8_t *p;
    size_t n;
    size_t off = 0;
    bool ok = true;
    template <class T>
    T get() {
        T v{};
        if (off + sizeof(T) > n) {
            ok = false;
            return v;
        }
        memcpy(&v, p + off, sizeof(T));
        off += sizeof(T);
        return v;
    }
    uint8_t u8() { return get<uint8_t>(); }
    uint16_t u16() { return get<uint16_t>(); }
    uint32_t u32() { return get<uint32_t>(); }
    int32_t i32() { return get<int32_t>(); }
    uint64_t u64() { return get<uint64_t>(); }
    std::vector<uint8_t> bytes() {
        const uint32_t len = u32();
        if (!ok || off + len > n) {
            ok = false;
            return {};
        }
        std::vector<uint8_t> v(p + off, p + off + len);
        off += len;
        return v;
    }
    std::string str() {
        const auto v = bytes();
        return std::string(v.begin(), v.end());
    }
};

struct HostBinAttr {
    uint16_t id = 0;
    std::vector<uint8_t> data;
};
struct HostIntAttr {
    uint16_t id = 0;
    uint32_t num = 0;
};
struct HostMember {
    uint16_t id = 0;
    std::string npid;
    uint64_t join_date = 0;
    uint8_t team = 0;
    uint32_t flag = 0;
    std::vector<HostBinAttr> bin;
};
struct HostRoomInternal {
    uint64_t room_id = 0;
    uint32_t world_id = 0;
    uint64_t lobby_id = 0;
    uint16_t max_slot = 0;
    uint32_t flag_attr = 0;
    uint16_t owner_id = 0;
    uint16_t me_id = 0;
    std::vector<HostMember> members;
    std::vector<HostBinAttr> bin;
};
struct HostRoomExternal {
    uint64_t room_id = 0;
    uint32_t world_id = 0;
    uint64_t lobby_id = 0;
    uint16_t max_slot = 0;
    uint16_t cur_members = 0;
    uint32_t flag_attr = 0;
    std::string owner_npid;
    std::vector<HostIntAttr> sint;
    std::vector<HostBinAttr> sbin;
    std::vector<HostBinAttr> bin;
};

std::vector<HostBinAttr> read_bin_list(Reader &r) {
    std::vector<HostBinAttr> v(r.u16());
    for (auto &a : v) {
        a.id = r.u16();
        a.data = r.bytes();
    }
    return v;
}

HostMember read_member(Reader &r) {
    HostMember m;
    m.id = r.u16();
    m.npid = r.str();
    m.join_date = r.u64();
    m.team = r.u8();
    m.flag = r.u32();
    m.bin = read_bin_list(r);
    return m;
}

HostRoomInternal read_room_internal(Reader &r) {
    HostRoomInternal room;
    room.room_id = r.u64();
    room.world_id = r.u32();
    room.lobby_id = r.u64();
    room.max_slot = r.u16();
    room.flag_attr = r.u32();
    room.owner_id = r.u16();
    room.me_id = r.u16();
    room.members.resize(r.u16());
    for (auto &m : room.members)
        m = read_member(r);
    room.bin = read_bin_list(r);
    return room;
}

HostRoomExternal read_room_external(Reader &r) {
    HostRoomExternal room;
    room.room_id = r.u64();
    room.world_id = r.u32();
    room.lobby_id = r.u64();
    room.max_slot = r.u16();
    room.cur_members = r.u16();
    room.flag_attr = r.u32();
    room.owner_npid = r.str();
    room.sint.resize(r.u16());
    for (auto &a : room.sint) {
        a.id = r.u16();
        a.num = r.u32();
    }
    room.sbin = read_bin_list(r);
    room.bin = read_bin_list(r);
    return room;
}

std::string printable(const uint8_t *p, size_t n, size_t max = 160) {
    std::string s;
    for (size_t i = 0; i < n && i < max; i++) {
        const char c = static_cast<char>(p[i]);
        s += (c >= 0x20 && c < 0x7f) ? c : '.';
    }
    if (n > max)
        s += "...";
    return s;
}

// Bump allocator over one guest block that lives for a single callback
struct Arena {
    MemState &mem;
    Address base = 0;
    uint32_t size = 0;
    uint32_t used = 0;

    Arena(MemState &mem_, uint32_t size_)
        : mem(mem_)
        , size(size_) {
        base = alloc(mem, size, "np_matching2_cb");
    }
    ~Arena() {
        if (base)
            free(mem, base);
    }
    Arena(const Arena &) = delete;
    Arena &operator=(const Arena &) = delete;

    template <class T>
    Address make(uint32_t count = 1) {
        const uint32_t al = alignof(T) < 4 ? 4 : static_cast<uint32_t>(alignof(T));
        used = (used + al - 1) & ~(al - 1);
        const uint32_t bytes = static_cast<uint32_t>(sizeof(T)) * count;
        if (!base || used + bytes > size) {
            LOG_ERROR("[M2] callback arena exhausted ({} + {} > {})", used, bytes, size);
            return 0;
        }
        const Address a = base + used;
        used += bytes;
        memset(Ptr<uint8_t>(a).get(mem), 0, bytes);
        return a;
    }
    template <class T>
    T *at(Address a) { return Ptr<T>(a).get(mem); }
    Address blob(const std::vector<uint8_t> &d) {
        const Address a = make<uint8_t>(static_cast<uint32_t>(d.empty() ? 1 : d.size()));
        if (a && !d.empty())
            memcpy(at<uint8_t>(a), d.data(), d.size());
        return a;
    }
};

void fill_npid(np::SceNpId &id, const std::string &name) {
    memset(&id, 0, sizeof(id));
    strncpy(id.handle.data, name.c_str(), SCE_NP_ONLINEID_MAX_LENGTH);
    id.isIdValid = 1;
    memcpy(id.opt.platformType, "psp2", 4);
}

Address build_bin_attrs(Arena &a, const std::vector<HostBinAttr> &v, uint32_t &num) {
    num = static_cast<uint32_t>(v.size());
    if (v.empty())
        return 0;
    const Address arr = a.make<m2::BinAttr>(num);
    for (uint32_t i = 0; i < num && arr; i++) {
        const Address data = a.blob(v[i].data);
        auto *e = a.at<m2::BinAttr>(arr) + i;
        e->id = v[i].id;
        e->ptr = Ptr<void>(data);
        e->size = static_cast<uint32_t>(v[i].data.size());
    }
    return arr;
}

Address build_member(Arena &a, const HostMember &m) {
    const Address addr = a.make<m2::RoomMemberDataInternal>();
    if (!addr)
        return 0;
    uint32_t nbin = 0;
    Address bin_arr = 0;
    if (!m.bin.empty()) {
        nbin = static_cast<uint32_t>(m.bin.size());
        bin_arr = a.make<m2::RoomMemberBinAttrInternal>(nbin);
        for (uint32_t i = 0; i < nbin && bin_arr; i++) {
            const Address data = a.blob(m.bin[i].data);
            auto *e = a.at<m2::RoomMemberBinAttrInternal>(bin_arr) + i;
            e->updateDate = m.join_date;
            e->data.id = m.bin[i].id;
            e->data.ptr = Ptr<void>(data);
            e->data.size = static_cast<uint32_t>(m.bin[i].data.size());
        }
    }
    auto *d = a.at<m2::RoomMemberDataInternal>(addr);
    fill_npid(d->npId, m.npid);
    d->joinDate = m.join_date;
    d->memberId = m.id;
    d->teamId = m.team;
    d->natType = 2;
    d->flagAttr = m.flag;
    d->roomMemberBinAttrInternal = Ptr<m2::RoomMemberBinAttrInternal>(bin_arr);
    d->roomMemberBinAttrInternalNum = nbin;
    return addr;
}

Address build_room_internal(Arena &a, const HostRoomInternal &room) {
    const Address addr = a.make<m2::RoomDataInternal>();
    if (!addr)
        return 0;
    Address prev = 0, first = 0, me = 0, owner = 0;
    uint64_t joined = 0;
    for (const auto &m : room.members) {
        const Address ma = build_member(a, m);
        if (!first)
            first = ma;
        if (prev)
            a.at<m2::RoomMemberDataInternal>(prev)->next = Ptr<m2::RoomMemberDataInternal>(ma);
        prev = ma;
        if (m.id == room.me_id)
            me = ma;
        if (m.id == room.owner_id)
            owner = ma;
        if (m.id >= 1 && m.id <= 64)
            joined |= 1ull << (m.id - 1);
    }
    uint32_t nbin = 0;
    Address bin_arr = 0;
    if (!room.bin.empty()) {
        nbin = static_cast<uint32_t>(room.bin.size());
        bin_arr = a.make<m2::RoomBinAttrInternal>(nbin);
        for (uint32_t i = 0; i < nbin && bin_arr; i++) {
            const Address data = a.blob(room.bin[i].data);
            auto *e = a.at<m2::RoomBinAttrInternal>(bin_arr) + i;
            e->updateMemberId = room.owner_id;
            e->data.id = room.bin[i].id;
            e->data.ptr = Ptr<void>(data);
            e->data.size = static_cast<uint32_t>(room.bin[i].data.size());
        }
    }
    auto *d = a.at<m2::RoomDataInternal>(addr);
    d->maxSlot = room.max_slot;
    d->serverId = 1;
    d->worldId = room.world_id;
    d->lobbyId = room.lobby_id;
    d->roomId = room.room_id;
    d->joinedSlotMask = joined;
    d->publicSlotNum = room.max_slot;
    d->openPublicSlotNum = static_cast<uint16_t>(room.max_slot > room.members.size() ? room.max_slot - room.members.size() : 0);
    d->memberList.members = Ptr<m2::RoomMemberDataInternal>(first);
    d->memberList.membersNum = static_cast<uint32_t>(room.members.size());
    d->memberList.me = Ptr<m2::RoomMemberDataInternal>(me);
    d->memberList.owner = Ptr<m2::RoomMemberDataInternal>(owner);
    d->flagAttr = room.flag_attr;
    d->roomBinAttrInternal = Ptr<m2::RoomBinAttrInternal>(bin_arr);
    d->roomBinAttrInternalNum = nbin;
    return addr;
}

Address build_room_external(Arena &a, const HostRoomExternal &room) {
    const Address addr = a.make<m2::RoomDataExternal>();
    if (!addr)
        return 0;
    const Address owner = a.make<np::SceNpId>();
    if (owner)
        fill_npid(*a.at<np::SceNpId>(owner), room.owner_npid);
    Address sint = 0;
    if (!room.sint.empty()) {
        sint = a.make<m2::IntAttr>(static_cast<uint32_t>(room.sint.size()));
        for (size_t i = 0; i < room.sint.size() && sint; i++) {
            a.at<m2::IntAttr>(sint)[i].id = room.sint[i].id;
            a.at<m2::IntAttr>(sint)[i].num = room.sint[i].num;
        }
    }
    uint32_t nsbin = 0, nbin = 0;
    const Address sbin = build_bin_attrs(a, room.sbin, nsbin);
    const Address bin = build_bin_attrs(a, room.bin, nbin);
    auto *d = a.at<m2::RoomDataExternal>(addr);
    d->maxSlot = room.max_slot;
    d->curMemberNum = room.cur_members;
    d->serverId = 1;
    d->worldId = room.world_id;
    d->lobbyId = room.lobby_id;
    d->roomId = room.room_id;
    d->publicSlotNum = room.max_slot;
    d->openPublicSlotNum = static_cast<uint16_t>(room.max_slot > room.cur_members ? room.max_slot - room.cur_members : 0);
    d->owner = Ptr<np::SceNpId>(owner);
    d->flagAttr = room.flag_attr;
    d->roomSearchableIntAttrExternal = Ptr<m2::IntAttr>(sint);
    d->roomSearchableIntAttrExternalNum = static_cast<uint32_t>(room.sint.size());
    d->roomSearchableBinAttrExternal = Ptr<m2::BinAttr>(sbin);
    d->roomSearchableBinAttrExternalNum = nsbin;
    d->roomBinAttrExternal = Ptr<m2::BinAttr>(bin);
    d->roomBinAttrExternalNum = nbin;
    return addr;
}

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

enum class CbKind {
    Context,
    Request,
    RoomEvent,
    RoomMessage,
};

struct PendingCb {
    CbKind kind = CbKind::Request;
    Address fn = 0;
    Address arg = 0;
    m2::Event event = 0;
    uint8_t cause = 0;
    int32_t error = 0;
    m2::RequestId req_id = 0;
    uint64_t room_id = 0;
    m2::MemberId src_member = 0;
    // Builds the callback's data in guest memory; returns 0 for none
    std::function<Address(Arena &)> build;
};

struct PendingRequest {
    m2::RequestId id = 0;
    m2::Event event = 0;
    Address fn = 0;
    Address arg = 0;
};

struct Matching2State {
    std::mutex mutex;
    m2::ContextId ctx_id = 0;
    std::string npid;
    Address ctx_cb = 0, ctx_cb_arg = 0;
    Address room_event_cb = 0, room_event_cb_arg = 0;
    Address room_msg_cb = 0, room_msg_cb_arg = 0;
    Address default_req_cb = 0, default_req_cb_arg = 0;
    m2::RequestId next_req_id = 1;
    std::vector<PendingRequest> requests;
    std::deque<PendingCb> ready;
    HostRoomInternal room; // The room the user is in (room_id 0 when none)

    std::mutex send_mutex;
    socket_t sock = BAD_SOCKET;
    std::thread reader;
    std::atomic<bool> connected = false;

    // A joinable std::thread would call std::terminate when the emulator exits while connected
    ~Matching2State() {
        if (sock != BAD_SOCKET) {
#ifdef _WIN32
            shutdown(sock, SD_BOTH);
#else
            shutdown(sock, SHUT_RDWR);
#endif
            close_socket(sock);
        }
        if (reader.joinable())
            reader.join();
    }
};

Matching2State g_m2;

bool send_frame(MsgType type, const Writer &w) {
    const std::lock_guard<std::mutex> lock(g_m2.send_mutex);
    if (g_m2.sock == BAD_SOCKET)
        return false;
    std::vector<uint8_t> frame(5 + w.b.size());
    const uint32_t len = static_cast<uint32_t>(1 + w.b.size());
    memcpy(frame.data(), &len, 4);
    frame[4] = type;
    if (!w.b.empty())
        memcpy(frame.data() + 5, w.b.data(), w.b.size());
    size_t sent = 0;
    while (sent < frame.size()) {
        const int r = ::send(g_m2.sock, reinterpret_cast<const char *>(frame.data() + sent), static_cast<int>(frame.size() - sent), 0);
        if (r <= 0)
            return false;
        sent += r;
    }
    return true;
}

bool recv_all(socket_t s, uint8_t *p, size_t n) {
    size_t got = 0;
    while (got < n) {
        const int r = ::recv(s, reinterpret_cast<char *>(p + got), static_cast<int>(n - got), 0);
        if (r <= 0)
            return false;
        got += r;
    }
    return true;
}

// Takes the pending request with this id; the caller holds the mutex
std::optional<PendingRequest> take_request(m2::RequestId id) {
    for (auto it = g_m2.requests.begin(); it != g_m2.requests.end(); ++it) {
        if (it->id == id) {
            PendingRequest r = *it;
            g_m2.requests.erase(it);
            return r;
        }
    }
    return std::nullopt;
}

void handle_response(Reader &r) {
    const m2::RequestId id = r.u32();
    const m2::Event event = r.u16();
    const int32_t error = r.i32();
    const auto req = take_request(id);
    if (!req) {
        LOG_WARN("[M2] response for unknown request {}", id);
        return;
    }
    PendingCb cb;
    cb.kind = CbKind::Request;
    cb.fn = req->fn;
    cb.arg = req->arg;
    cb.event = event;
    cb.error = error;
    cb.req_id = id;
    if (error != 0) {
        LOG_WARN("[M2] <- request {} event {:#06x} failed: {:#x}", id, event, static_cast<uint32_t>(error));
    } else {
        switch (event) {
        case m2::REQUEST_EVENT_CreateJoinRoom:
        case m2::REQUEST_EVENT_JoinRoom: {
            const HostRoomInternal room = read_room_internal(r);
            g_m2.room = room;
            LOG_INFO("[M2] <- {} room={:#x} me={} owner={} members={}", event == m2::REQUEST_EVENT_JoinRoom ? "JoinRoom" : "CreateJoinRoom", room.room_id, room.me_id,
                room.owner_id, room.members.size());
            cb.build = [room](Arena &a) -> Address {
                const Address resp = a.make<m2::CreateJoinRoomResponse>();
                if (resp)
                    a.at<m2::CreateJoinRoomResponse>(resp)->roomDataInternal = Ptr<m2::RoomDataInternal>(build_room_internal(a, room));
                return resp;
            };
            break;
        }
        case m2::REQUEST_EVENT_SearchRoom: {
            const uint32_t start = r.u32();
            const uint32_t total = r.u32();
            std::vector<HostRoomExternal> rooms(r.u16());
            for (auto &room : rooms)
                room = read_room_external(r);
            LOG_INFO("[M2] <- SearchRoom total={} returned={}", total, rooms.size());
            cb.build = [start, total, rooms](Arena &a) -> Address {
                const Address resp = a.make<m2::SearchRoomResponse>();
                if (!resp)
                    return 0;
                Address prev = 0, first = 0;
                for (const auto &room : rooms) {
                    const Address ra = build_room_external(a, room);
                    if (!first)
                        first = ra;
                    if (prev)
                        a.at<m2::RoomDataExternal>(prev)->next = Ptr<m2::RoomDataExternal>(ra);
                    prev = ra;
                }
                auto *d = a.at<m2::SearchRoomResponse>(resp);
                d->range.startIndex = start;
                d->range.total = total;
                d->range.resultCount = static_cast<uint32_t>(rooms.size());
                d->roomDataExternal = Ptr<m2::RoomDataExternal>(first);
                return resp;
            };
            break;
        }
        case m2::REQUEST_EVENT_LeaveRoom: {
            const uint64_t room_id = r.u64();
            if (g_m2.room.room_id == room_id)
                g_m2.room = {};
            LOG_INFO("[M2] <- LeaveRoom room={:#x}", room_id);
            cb.build = [room_id](Arena &a) -> Address {
                const Address resp = a.make<m2::LeaveRoomResponse>();
                if (resp)
                    a.at<m2::LeaveRoomResponse>(resp)->roomId = room_id;
                return resp;
            };
            break;
        }
        default:
            LOG_INFO("[M2] <- request {} event {:#06x} ok", id, event);
            break;
        }
    }
    g_m2.ready.push_back(std::move(cb));
}

void handle_room_event(Reader &r) {
    const uint64_t room_id = r.u64();
    const m2::Event event = r.u16();
    const uint8_t cause = r.u8();
    PendingCb cb;
    cb.kind = CbKind::RoomEvent;
    cb.fn = g_m2.room_event_cb;
    cb.arg = g_m2.room_event_cb_arg;
    cb.event = event;
    cb.room_id = room_id;
    switch (event) {
    case m2::ROOM_EVENT_MemberJoined:
    case m2::ROOM_EVENT_MemberLeft:
    case m2::ROOM_EVENT_Kickedout: {
        const HostMember m = read_member(r);
        LOG_INFO("[M2] <- room {:#x} event {:#06x} member {} ({}) cause {}", room_id, event, m.id, m.npid, cause);
        if (g_m2.room.room_id == room_id) {
            auto &members = g_m2.room.members;
            std::erase_if(members, [&](const HostMember &x) { return x.id == m.id; });
            if (event == m2::ROOM_EVENT_MemberJoined)
                members.push_back(m);
        }
        cb.build = [m, cause](Arena &a) -> Address {
            const Address info = a.make<m2::RoomMemberUpdateInfo>();
            if (!info)
                return 0;
            const Address ma = build_member(a, m);
            auto *d = a.at<m2::RoomMemberUpdateInfo>(info);
            d->roomMemberDataInternal = Ptr<m2::RoomMemberDataInternal>(ma);
            d->eventCause = cause;
            return info;
        };
        break;
    }
    case m2::ROOM_EVENT_RoomOwnerChanged: {
        const uint16_t prev = r.u16();
        const uint16_t next = r.u16();
        LOG_INFO("[M2] <- room {:#x} owner {} -> {}", room_id, prev, next);
        if (g_m2.room.room_id == room_id)
            g_m2.room.owner_id = next;
        cb.build = [prev, next, cause](Arena &a) -> Address {
            const Address info = a.make<m2::RoomOwnerUpdateInfo>();
            if (info) {
                auto *d = a.at<m2::RoomOwnerUpdateInfo>(info);
                d->prevOwner = prev;
                d->newOwner = next;
                d->eventCause = cause;
            }
            return info;
        };
        break;
    }
    default: {
        LOG_INFO("[M2] <- room {:#x} event {:#06x} cause {}", room_id, event, cause);
        if (event == m2::ROOM_EVENT_RoomDestroyed && g_m2.room.room_id == room_id)
            g_m2.room = {};
        cb.build = [cause](Arena &a) -> Address {
            const Address info = a.make<m2::RoomUpdateInfo>();
            if (info)
                a.at<m2::RoomUpdateInfo>(info)->eventCause = cause;
            return info;
        };
        break;
    }
    }
    g_m2.ready.push_back(std::move(cb));
}

void handle_room_message(Reader &r) {
    const uint64_t room_id = r.u64();
    const uint16_t src = r.u16();
    const std::string src_npid = r.str();
    const uint8_t cast_type = r.u8();
    const std::vector<uint8_t> msg = r.bytes();
    LOG_INFO("[M2] <- msg room={:#x} from {} ({}) cast={} len={} \"{}\"", room_id, src, src_npid, cast_type, msg.size(), printable(msg.data(), msg.size()));
    PendingCb cb;
    cb.kind = CbKind::RoomMessage;
    cb.fn = g_m2.room_msg_cb;
    cb.arg = g_m2.room_msg_cb_arg;
    cb.event = m2::ROOM_MSG_EVENT_Message;
    cb.room_id = room_id;
    cb.src_member = src;
    const uint16_t me = g_m2.room.me_id;
    cb.build = [msg, src_npid, cast_type, me](Arena &a) -> Address {
        const Address info = a.make<m2::RoomMessageInfo>();
        if (!info)
            return 0;
        const Address dst = a.make<m2::RoomMessageDestination>();
        const Address src_id = a.make<np::SceNpId>();
        // The game reads the message as a C string and never reads msgLen
        std::vector<uint8_t> text = msg;
        text.push_back(0);
        const Address data = a.blob(text);
        if (dst)
            a.at<m2::RoomMessageDestination>(dst)->unicastTarget = me;
        if (src_id)
            fill_npid(*a.at<np::SceNpId>(src_id), src_npid);
        auto *d = a.at<m2::RoomMessageInfo>(info);
        d->castType = cast_type;
        d->dst = Ptr<m2::RoomMessageDestination>(dst);
        d->srcMember = Ptr<np::SceNpId>(src_id);
        d->msg = Ptr<const void>(data);
        d->msgLen = static_cast<uint32_t>(msg.size());
        return info;
    };
    g_m2.ready.push_back(std::move(cb));
}

void handle_server_frame(uint8_t type, Reader &r) {
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    switch (type) {
    case S_HELLO:
        LOG_INFO("[M2] server hello: {}", r.str());
        break;
    case S_RESPONSE:
        handle_response(r);
        break;
    case S_ROOM_EVENT:
        handle_room_event(r);
        break;
    case S_ROOM_MESSAGE:
        handle_room_message(r);
        break;
    default:
        LOG_WARN("[M2] unknown server frame type {}", type);
        break;
    }
}

void reader_loop(socket_t s) {
    std::vector<uint8_t> buf;
    while (true) {
        uint32_t len = 0;
        if (!recv_all(s, reinterpret_cast<uint8_t *>(&len), 4) || len == 0 || len > (16u << 20))
            break;
        buf.resize(len);
        if (!recv_all(s, buf.data(), len))
            break;
        Reader r{ buf.data() + 1, len - 1 };
        handle_server_frame(buf[0], r);
        if (!r.ok)
            LOG_ERROR("[M2] malformed server frame type {}", buf[0]);
    }
    if (g_m2.connected.exchange(false))
        LOG_WARN("[M2] disconnected from the NP server");
}

void disconnect() {
    {
        const std::lock_guard<std::mutex> lock(g_m2.send_mutex);
        if (g_m2.sock != BAD_SOCKET) {
#ifdef _WIN32
            shutdown(g_m2.sock, SD_BOTH);
#else
            shutdown(g_m2.sock, SHUT_RDWR);
#endif
            close_socket(g_m2.sock);
            g_m2.sock = BAD_SOCKET;
        }
    }
    g_m2.connected = false;
    if (g_m2.reader.joinable())
        g_m2.reader.join();
}

// addr is Settings > Network > NP Server, host:port (port 31313 when left out)
bool connect_server(const std::string &addr) {
    if (g_m2.connected)
        return true;
    disconnect();
    if (addr.empty()) {
        LOG_ERROR("[M2] no NP server set (Settings > Network > NP Server)");
        return false;
    }
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    const auto colon = addr.rfind(':');
    const std::string host = colon == std::string::npos ? addr : addr.substr(0, colon);
    const std::string port = colon == std::string::npos ? "31313" : addr.substr(colon + 1);
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
        LOG_ERROR("[M2] cannot resolve NP server {}", addr);
        return false;
    }
    const socket_t s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    const bool ok = s != BAD_SOCKET && ::connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0;
    freeaddrinfo(res);
    if (!ok) {
        if (s != BAD_SOCKET)
            close_socket(s);
        LOG_ERROR("[M2] cannot connect to NP server {}", addr);
        return false;
    }
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char *>(&one), sizeof(one));
    {
        const std::lock_guard<std::mutex> lock(g_m2.send_mutex);
        g_m2.sock = s;
    }
    g_m2.connected = true;
    g_m2.reader = std::thread(reader_loop, s);
    Writer w;
    w.str(g_m2.npid);
    w.u32(1); // Protocol version
    send_frame(C_HELLO, w);
    LOG_INFO("[M2] connected to NP server {} as {}", addr, g_m2.npid);
    return true;
}

void write_bin_attrs(Writer &w, const MemState &mem, Ptr<m2::BinAttr> arr, uint32_t num) {
    const m2::BinAttr *a = arr.get(mem);
    if (!a)
        num = 0;
    w.u16(static_cast<uint16_t>(num));
    for (uint32_t i = 0; i < num; i++) {
        w.u16(a[i].id);
        const uint8_t *d = a[i].ptr.cast<uint8_t>().get(mem);
        w.bytes(d, d ? a[i].size : 0);
    }
}

void write_int_attrs(Writer &w, const MemState &mem, Ptr<m2::IntAttr> arr, uint32_t num) {
    const m2::IntAttr *a = arr.get(mem);
    if (!a)
        num = 0;
    w.u16(static_cast<uint16_t>(num));
    for (uint32_t i = 0; i < num; i++) {
        LOG_INFO("[M2]   intAttr id={:#x} num={}", a[i].id, a[i].num);
        w.u16(a[i].id);
        w.u32(a[i].num);
    }
}

// Registers a request that is answered later; the caller holds the mutex
m2::RequestId add_request(m2::Event event, const m2::RequestOptParam *opt) {
    PendingRequest req;
    req.id = g_m2.next_req_id++;
    req.event = event;
    if (opt && opt->cbFunc) {
        req.fn = opt->cbFunc.address();
        req.arg = opt->cbFuncArg.address();
    } else {
        req.fn = g_m2.default_req_cb;
        req.arg = g_m2.default_req_cb_arg;
    }
    g_m2.requests.push_back(req);
    return req.id;
}

// Fails a request at once, as if the server had answered with an error; the caller holds the mutex
void fail_request(m2::RequestId id, m2::Event event, int32_t error) {
    const auto req = take_request(id);
    if (!req)
        return;
    PendingCb cb;
    cb.kind = CbKind::Request;
    cb.fn = req->fn;
    cb.arg = req->arg;
    cb.event = event;
    cb.error = error;
    cb.req_id = id;
    g_m2.ready.push_back(std::move(cb));
}

void push_context_event(m2::Event event, uint8_t cause, int32_t error) {
    PendingCb cb;
    cb.kind = CbKind::Context;
    cb.fn = g_m2.ctx_cb;
    cb.arg = g_m2.ctx_cb_arg;
    cb.event = event;
    cb.cause = cause;
    cb.error = error;
    g_m2.ready.push_back(std::move(cb));
}

// Sends a request frame, or fails the request when the server is gone; the caller holds the mutex
void send_request(MsgType type, const Writer &w, m2::RequestId id, m2::Event event) {
    if (!send_frame(type, w)) {
        LOG_ERROR("[M2] request {} ({:#06x}) not sent: no NP server", id, event);
        fail_request(id, event, static_cast<int32_t>(m2::ERROR_SERVER_NOT_AVAILABLE));
    }
}

} // namespace

void np_matching2_dispatch_callbacks(EmuEnvState &emuenv, SceUID thread_id) {
    std::deque<PendingCb> ready;
    {
        const std::lock_guard<std::mutex> lock(g_m2.mutex);
        ready.swap(g_m2.ready);
    }
    if (ready.empty())
        return;
    const ThreadStateRef thread = emuenv.kernel.get_thread(thread_id);
    for (auto &cb : ready) {
        if (!cb.fn) {
            LOG_WARN("[M2] no guest callback for event {:#06x}, dropped", cb.event);
            continue;
        }
        Arena arena(emuenv.mem, 256 * 1024);
        const Address data = cb.build ? cb.build(arena) : 0;
        const uint32_t lo = static_cast<uint32_t>(cb.room_id);
        const uint32_t hi = static_cast<uint32_t>(cb.room_id >> 32);
        const uint32_t ctx = g_m2.ctx_id;
        switch (cb.kind) {
        case CbKind::Context:
            LOG_INFO("[M2] -> context cb event {:#06x} cause {} error {:#x}", cb.event, cb.cause, static_cast<uint32_t>(cb.error));
            thread->call_guest(cb.fn, { ctx, cb.event, cb.cause, static_cast<uint32_t>(cb.error), cb.arg });
            break;
        case CbKind::Request:
            LOG_INFO("[M2] -> request cb req {} event {:#06x} error {:#x} data {:#x}", cb.req_id, cb.event, static_cast<uint32_t>(cb.error), data);
            thread->call_guest(cb.fn, { ctx, cb.req_id, cb.event, static_cast<uint32_t>(cb.error), data, cb.arg });
            break;
        case CbKind::RoomEvent:
            LOG_INFO("[M2] -> room event cb {:#06x} data {:#x}", cb.event, data);
            thread->call_guest(cb.fn, { ctx, 0, lo, hi, cb.event, data, cb.arg });
            break;
        case CbKind::RoomMessage:
            LOG_INFO("[M2] -> room message cb from {} data {:#x}", cb.src_member, data);
            thread->call_guest(cb.fn, { ctx, 0, lo, hi, cb.src_member, cb.event, data, cb.arg });
            break;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------------------------

EXPORT(int, sceNpMatching2AbortContextStart) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2AbortRequest, m2::ContextId ctxId, m2::RequestId reqId) {
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    LOG_INFO("[M2] AbortRequest {}", reqId);
    take_request(reqId);
    return 0;
}

EXPORT(int, sceNpMatching2ContextStart, m2::ContextId ctxId, SceUInt64 timeout) {
    LOG_INFO("[M2] ContextStart ctx={} timeout={}us", ctxId, timeout);
    if (ctxId == 0 || ctxId != g_m2.ctx_id)
        return m2::ERROR_CONTEXT_NOT_FOUND;
    const bool ok = connect_server(emuenv.cfg.current_config.np_server);
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    if (ok)
        push_context_event(m2::CONTEXT_EVENT_Start, m2::EVENT_CAUSE_CONTEXT_ACTION, 0);
    else
        push_context_event(m2::CONTEXT_EVENT_StartOver, m2::EVENT_CAUSE_CONNECTION_ERROR, static_cast<int32_t>(m2::ERROR_SERVER_NOT_AVAILABLE));
    return 0;
}

EXPORT(int, sceNpMatching2ContextStop, m2::ContextId ctxId) {
    LOG_INFO("[M2] ContextStop ctx={}", ctxId);
    disconnect();
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    g_m2.room = {};
    push_context_event(m2::CONTEXT_EVENT_Stop, m2::EVENT_CAUSE_CONTEXT_ACTION, 0);
    return 0;
}

EXPORT(int, sceNpMatching2CreateContext, const np::SceNpId *npId, const np::CommunicationID *commId, const void *passPhrase, m2::ContextId *ctxId) {
    if (!ctxId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    g_m2.npid = npId && npId->handle.data[0] ? std::string(npId->handle.data, strnlen(npId->handle.data, SCE_NP_ONLINEID_MAX_LENGTH)) : emuenv.io.user_name;
    g_m2.ctx_id = 1;
    *ctxId = g_m2.ctx_id;
    LOG_INFO("[M2] CreateContext npid={} -> ctx {}", g_m2.npid, g_m2.ctx_id);
    return 0;
}

EXPORT(int, sceNpMatching2CreateJoinRoom, m2::ContextId ctxId, const m2::CreateJoinRoomRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!req || !reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    const MemState &mem = emuenv.mem;
    *reqId = add_request(m2::REQUEST_EVENT_CreateJoinRoom, opt);
    LOG_INFO("[M2] CreateJoinRoom req={} world={} lobby={:#x} maxSlot={} flag={:#x} sint={} sbin={} bin={} ibin={} mbin={} team={}", *reqId, req->worldId, req->lobbyId,
        req->maxSlot, req->flagAttr, req->roomSearchableIntAttrExternalNum, req->roomSearchableBinAttrExternalNum, req->roomBinAttrExternalNum,
        req->roomBinAttrInternalNum, req->roomMemberBinAttrInternalNum, req->teamId);
    Writer w;
    w.u32(*reqId);
    w.u32(req->worldId);
    w.u64(req->lobbyId);
    w.u16(static_cast<uint16_t>(req->maxSlot));
    w.u32(req->flagAttr);
    write_int_attrs(w, mem, req->roomSearchableIntAttrExternal, req->roomSearchableIntAttrExternalNum);
    write_bin_attrs(w, mem, req->roomSearchableBinAttrExternal, req->roomSearchableBinAttrExternalNum);
    write_bin_attrs(w, mem, req->roomBinAttrExternal, req->roomBinAttrExternalNum);
    write_bin_attrs(w, mem, req->roomBinAttrInternal, req->roomBinAttrInternalNum);
    write_bin_attrs(w, mem, req->roomMemberBinAttrInternal, req->roomMemberBinAttrInternalNum);
    w.u8(req->teamId);
    send_request(C_CREATE_JOIN_ROOM, w, *reqId, m2::REQUEST_EVENT_CreateJoinRoom);
    return 0;
}

EXPORT(int, sceNpMatching2DestroyContext, m2::ContextId ctxId) {
    LOG_INFO("[M2] DestroyContext ctx={}", ctxId);
    disconnect();
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    g_m2.ctx_id = 0;
    g_m2.requests.clear();
    g_m2.room = {};
    return 0;
}

EXPORT(int, sceNpMatching2GetLobbyInfoList) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetMemoryInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetRoomDataExternalList) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetRoomDataInternal) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetRoomMemberDataExternalList) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetRoomMemberDataInternal) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetRoomMemberIdListLocal, m2::ContextId ctxId, SceUInt64 roomId, int sortMethod, m2::MemberId *memberId, uint32_t memberIdNum) {
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    if (g_m2.room.room_id != roomId)
        return m2::ERROR_INVALID_ARGUMENT;
    uint32_t n = 0;
    for (const auto &m : g_m2.room.members) {
        if (memberId && n < memberIdNum)
            memberId[n] = m.id;
        n++;
    }
    LOG_INFO("[M2] GetRoomMemberIdListLocal room={:#x} -> {}", roomId, n);
    return static_cast<int>(n);
}

EXPORT(int, sceNpMatching2GetRoomPasswordLocal) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetServerLocal, m2::ContextId ctxId, m2::Server *server) {
    LOG_INFO("[M2] GetServerLocal ctx={}", ctxId);
    if (!server)
        return m2::ERROR_INVALID_ARGUMENT;
    server->serverId = 1;
    server->status = 1; // Available
    server->padding = 0;
    return 0;
}

EXPORT(int, sceNpMatching2GetSignalingOptParamLocal) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetUserInfoList) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2GetWorldInfoList, m2::ContextId ctxId, const m2::GetWorldInfoListRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    *reqId = add_request(m2::REQUEST_EVENT_GetWorldInfoList, opt);
    LOG_INFO("[M2] GetWorldInfoList server={} req={}", req ? req->serverId : 0, *reqId);
    // One world, answered here: the server only keeps rooms
    const auto pending = take_request(*reqId);
    if (pending) {
        PendingCb cb;
        cb.kind = CbKind::Request;
        cb.fn = pending->fn;
        cb.arg = pending->arg;
        cb.event = m2::REQUEST_EVENT_GetWorldInfoList;
        cb.req_id = *reqId;
        cb.build = [](Arena &a) -> Address {
            const Address resp = a.make<m2::GetWorldInfoListResponse>();
            const Address world = a.make<m2::World>();
            if (!resp || !world)
                return 0;
            a.at<m2::World>(world)->worldId = 1;
            auto *r = a.at<m2::GetWorldInfoListResponse>(resp);
            r->world = Ptr<m2::World>(world);
            r->worldNum = 1;
            return resp;
        };
        g_m2.ready.push_back(std::move(cb));
    }
    return 0;
}

EXPORT(int, sceNpMatching2GrantRoomOwner) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2Init, SceSize poolSize, int threadPriority, int cpuAffinityMask, SceSize threadStackSize) {
    LOG_INFO("[M2] Init pool={} (NP server '{}')", poolSize, emuenv.cfg.current_config.np_server);
    return 0;
}

EXPORT(int, sceNpMatching2JoinLobby) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2JoinRoom, m2::ContextId ctxId, const m2::JoinRoomRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!req || !reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    const MemState &mem = emuenv.mem;
    *reqId = add_request(m2::REQUEST_EVENT_JoinRoom, opt);
    LOG_INFO("[M2] JoinRoom req={} room={:#x} mbin={} team={}", *reqId, req->roomId, req->roomMemberBinAttrInternalNum, req->teamId);
    Writer w;
    w.u32(*reqId);
    w.u64(req->roomId);
    write_bin_attrs(w, mem, req->roomMemberBinAttrInternal, req->roomMemberBinAttrInternalNum);
    w.u8(req->teamId);
    send_request(C_JOIN_ROOM, w, *reqId, m2::REQUEST_EVENT_JoinRoom);
    return 0;
}

EXPORT(int, sceNpMatching2KickoutRoomMember) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2LeaveLobby) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2LeaveRoom, m2::ContextId ctxId, const m2::LeaveRoomRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!req || !reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    *reqId = add_request(m2::REQUEST_EVENT_LeaveRoom, opt);
    LOG_INFO("[M2] LeaveRoom req={} room={:#x}", *reqId, req->roomId);
    Writer w;
    w.u32(*reqId);
    w.u64(req->roomId);
    send_request(C_LEAVE_ROOM, w, *reqId, m2::REQUEST_EVENT_LeaveRoom);
    return 0;
}

EXPORT(int, sceNpMatching2RegisterContextCallback, Ptr<void> cbFunc, Ptr<void> cbFuncArg) {
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    LOG_INFO("[M2] RegisterContextCallback {:#x} arg {:#x}", cbFunc.address(), cbFuncArg.address());
    g_m2.ctx_cb = cbFunc.address();
    g_m2.ctx_cb_arg = cbFuncArg.address();
    return 0;
}

EXPORT(int, sceNpMatching2RegisterLobbyEventCallback) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2RegisterLobbyMessageCallback) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2RegisterRoomEventCallback, m2::ContextId ctxId, Ptr<void> cbFunc, Ptr<void> cbFuncArg) {
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    LOG_INFO("[M2] RegisterRoomEventCallback {:#x} arg {:#x}", cbFunc.address(), cbFuncArg.address());
    g_m2.room_event_cb = cbFunc.address();
    g_m2.room_event_cb_arg = cbFuncArg.address();
    return 0;
}

EXPORT(int, sceNpMatching2RegisterRoomMessageCallback, m2::ContextId ctxId, Ptr<void> cbFunc, Ptr<void> cbFuncArg) {
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    LOG_INFO("[M2] RegisterRoomMessageCallback {:#x} arg {:#x}", cbFunc.address(), cbFuncArg.address());
    g_m2.room_msg_cb = cbFunc.address();
    g_m2.room_msg_cb_arg = cbFuncArg.address();
    return 0;
}

EXPORT(int, sceNpMatching2RegisterSignalingCallback) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SearchRoom, m2::ContextId ctxId, const m2::SearchRoomRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!req || !reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    const MemState &mem = emuenv.mem;
    *reqId = add_request(m2::REQUEST_EVENT_SearchRoom, opt);
    LOG_INFO("[M2] SearchRoom req={} option={:#x} world={} lobby={:#x} range={}+{} flagFilter={:#x} flagAttr={:#x} intFilters={} binFilters={} attrIds={}", *reqId,
        req->option, req->worldId, req->lobbyId, req->rangeFilter.startIndex, req->rangeFilter.max, req->flagFilter, req->flagAttr, req->intFilterNum, req->binFilterNum,
        req->attrIdNum);
    Writer w;
    w.u32(*reqId);
    w.i32(req->option);
    w.u32(req->worldId);
    w.u64(req->lobbyId);
    w.u32(req->rangeFilter.startIndex);
    w.u32(req->rangeFilter.max);
    w.u32(req->flagFilter);
    w.u32(req->flagAttr);
    const m2::IntSearchFilter *ifl = req->intFilter.get(mem);
    const uint32_t nint = ifl ? req->intFilterNum : 0;
    w.u16(static_cast<uint16_t>(nint));
    for (uint32_t i = 0; i < nint; i++) {
        LOG_INFO("[M2]   intFilter op={} id={:#x} num={}", ifl[i].searchOperator, ifl[i].attr.id, ifl[i].attr.num);
        w.u8(ifl[i].searchOperator);
        w.u16(ifl[i].attr.id);
        w.u32(ifl[i].attr.num);
    }
    const m2::BinSearchFilter *bfl = req->binFilter.get(mem);
    const uint32_t nbin = bfl ? req->binFilterNum : 0;
    w.u16(static_cast<uint16_t>(nbin));
    for (uint32_t i = 0; i < nbin; i++) {
        const uint8_t *d = bfl[i].attr.ptr.cast<uint8_t>().get(mem);
        w.u8(bfl[i].searchOperator);
        w.u16(bfl[i].attr.id);
        w.bytes(d, d ? bfl[i].attr.size : 0);
    }
    const uint16_t *ids = req->attrId.get(mem);
    const uint32_t nids = ids ? req->attrIdNum : 0;
    w.u16(static_cast<uint16_t>(nids));
    for (uint32_t i = 0; i < nids; i++)
        w.u16(ids[i]);
    send_request(C_SEARCH_ROOM, w, *reqId, m2::REQUEST_EVENT_SearchRoom);
    return 0;
}

EXPORT(int, sceNpMatching2SendLobbyChatMessage) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SendRoomChatMessage) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SendRoomMessage, m2::ContextId ctxId, const m2::SendRoomMessageRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!req || !reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    const MemState &mem = emuenv.mem;
    *reqId = add_request(m2::REQUEST_EVENT_SendRoomMessage, opt);
    const uint8_t *msg = req->msg.cast<const uint8_t>().get(mem);
    const uint32_t len = msg ? req->msgLen : 0;
    std::vector<uint16_t> dst;
    if (req->castType == 2) { // Unicast
        dst.push_back(req->dst.unicastTarget);
    } else if (req->castType == 3) { // Multicast
        const uint16_t *ids = req->dst.multicastTarget.memberId.get(mem);
        for (uint32_t i = 0; ids && i < req->dst.multicastTarget.memberIdNum; i++)
            dst.push_back(ids[i]);
    }
    LOG_INFO("[M2] SendRoomMessage req={} room={:#x} cast={} dst={} len={} option={:#x} \"{}\"", *reqId, req->roomId, req->castType, dst.size(), len, req->option,
        printable(msg, len));
    Writer w;
    w.u32(*reqId);
    w.u64(req->roomId);
    w.u8(req->castType);
    w.u16(static_cast<uint16_t>(dst.size()));
    for (const uint16_t d : dst)
        w.u16(d);
    w.bytes(msg, len);
    send_request(C_SEND_ROOM_MESSAGE, w, *reqId, m2::REQUEST_EVENT_SendRoomMessage);
    return 0;
}

EXPORT(int, sceNpMatching2SetDefaultRequestOptParam, m2::ContextId ctxId, const m2::RequestOptParam *opt) {
    if (!opt)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    LOG_INFO("[M2] SetDefaultRequestOptParam cb {:#x} arg {:#x} timeout {}", opt->cbFunc.address(), opt->cbFuncArg.address(), opt->timeout);
    g_m2.default_req_cb = opt->cbFunc.address();
    g_m2.default_req_cb_arg = opt->cbFuncArg.address();
    return 0;
}

EXPORT(int, sceNpMatching2SetRoomDataExternal, m2::ContextId ctxId, const m2::SetRoomDataExternalRequest *req, const m2::RequestOptParam *opt, m2::RequestId *reqId) {
    if (!req || !reqId)
        return m2::ERROR_INVALID_ARGUMENT;
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    const MemState &mem = emuenv.mem;
    *reqId = add_request(m2::REQUEST_EVENT_SetRoomDataExternal, opt);
    LOG_INFO("[M2] SetRoomDataExternal req={} room={:#x}", *reqId, req->roomId);
    Writer w;
    w.u32(*reqId);
    w.u64(req->roomId);
    write_int_attrs(w, mem, req->roomSearchableIntAttrExternal, req->roomSearchableIntAttrExternalNum);
    write_bin_attrs(w, mem, req->roomSearchableBinAttrExternal, req->roomSearchableBinAttrExternalNum);
    write_bin_attrs(w, mem, req->roomBinAttrExternal, req->roomBinAttrExternalNum);
    send_request(C_SET_ROOM_DATA_EXTERNAL, w, *reqId, m2::REQUEST_EVENT_SetRoomDataExternal);
    return 0;
}

EXPORT(int, sceNpMatching2SetRoomDataInternal) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SetRoomMemberDataInternal) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SetSignalingOptParam) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SetUserInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingCancelPeerNetInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingGetConnectionInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingGetConnectionStatus) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingGetLocalNetInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingGetPeerNetInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingGetPeerNetInfoResult) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2SignalingGetPingInfo) {
    return UNIMPLEMENTED();
}

EXPORT(int, sceNpMatching2Term) {
    LOG_INFO("[M2] Term");
    disconnect();
    const std::lock_guard<std::mutex> lock(g_m2.mutex);
    g_m2.ready.clear();
    g_m2.requests.clear();
    return 0;
}
