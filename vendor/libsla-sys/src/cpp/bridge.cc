#include <mutex>
#include <stdexcept>

#include "bridge.hh"
#include "rust/cxx.h"
#include "libsla-sys/src/sys.rs.h"

// Copied from architecture.cc
ElementId ELEM_PROCESSOR_SPEC = ElementId("processor_spec",147);

RustAssemblyEmitProxy::RustAssemblyEmitProxy(RustAssemblyEmit &emit)
    : inner(emit) {
}

void RustAssemblyEmitProxy::dump(
    const Address &addr,
    const std::string &mnemonic,
    const std::string &body
) {
    inner.dump(addr, mnemonic, body);
}

void RustPcodeEmitProxy::dump(
    const Address &addr,
    OpCode op_code,
    VarnodeData *outvar,
    VarnodeData *vars,
    int4 len
) {
    std::vector<VarnodeData> inputs(vars, vars + len);
    inner.dump(addr, op_code, outvar, inputs);
}

RustLoadImageProxy::RustLoadImageProxy() : LoadImage("undefined") { }

void RustLoadImageProxy::loadFill(uint1 *output_buf, int4 size, const Address &addr) {
    if (inner == nullptr) {
        throw std::runtime_error(std::string("inner image loader is null"));
    }

    try {
        inner->load_fill(output_buf, size, addr);
    } catch (const rust::Error& e) {
        throw DataUnavailError(string(e.what()));
    }
}

string RustLoadImageProxy::getArchType() const {
    return "undefined";
}

void RustLoadImageProxy::adjustVma(long adjust) {
    // TODO
}

RegisterVarnodeName::RegisterVarnodeName(std::pair<VarnodeData, std::string> pair) : pair(pair) {}
const VarnodeData& RegisterVarnodeName::getVarnode() const {
    return std::get<0>(pair);
}
const std::string& RegisterVarnodeName::getName() const {
    return std::get<1>(pair);
}

ContextTargetProxy::ContextTargetProxy(const ContextTarget &target) : target(target) {}
const Address& ContextTargetProxy::getAddress() const { return target.addr; }
int32_t ContextTargetProxy::getWord() const { return target.num; }
uint32_t ContextTargetProxy::getMask() const { return target.mask; }
uint32_t ContextTargetProxy::getValue() const { return target.value; }
uint32_t ContextTargetProxy::getHeld() const { return target.held; }
bool ContextTargetProxy::getFlow() const { return target.flow; }

SleighProxy::SleighProxy(unique_ptr<RustLoadImageProxy> loader, unique_ptr<ContextDatabase> context)
    : Sleigh(loader.get(), context.get()), loader(move(loader)), context(move(context)) {
}

unique_ptr<SleighProxy> construct_new_sleigh(unique_ptr<ContextDatabase> context) {
    auto loader = std::unique_ptr<RustLoadImageProxy>(new RustLoadImageProxy());
    return std::unique_ptr<SleighProxy>(new SleighProxy(move(loader), move(context)));
}

/// The decoder registers the specification's context fields in its own database, sizes its parse cache,
/// then takes the processor specification's context defaults.
DecoderProxy::DecoderProxy(const SleighProxy &sleigh, const DocumentStorage &processorSpec)
    : sleigh(sleigh), processorSpec(processorSpec), loader(new RustLoadImageProxy()),
      context(construct_new_context()), decoder(&sleigh, loader.get(), context.get()), written(false) {
    applyProcessorSpec(sleigh, processorSpec, *context);
}

unique_ptr<DecoderProxy> construct_new_decoder(const SleighProxy &sleigh, const DocumentStorage &processorSpec) {
    return std::unique_ptr<DecoderProxy>(new DecoderProxy(sleigh, processorSpec));
}

unique_ptr<ContextDatabase> construct_new_context() {
    return std::unique_ptr<ContextDatabase>(new ContextInternal());
}

RustPcodeEmitProxy::RustPcodeEmitProxy(RustPcodeEmit &emit)
    : inner(emit) {
}

void initialize_element_id() {
    ElementId::initialize();
}

void initialize_attribute_id() {
    AttributeId::initialize();
}

unique_ptr<Address> getAddress(const VarnodeData &data) {
    return std::unique_ptr<Address>(new Address(data.space, data.offset));
}

uint4 getSize(const VarnodeData &data) {
    return data.size;
}

/// A varnode's space and offset, read in place where getAddress allocates an Address.
AddrSpace *getVarnodeSpace(const VarnodeData &data) {
    return data.space;
}

uint8 getVarnodeOffset(const VarnodeData &data) {
    return data.offset;
}

const Document& parseDocumentIntoStore(DocumentStorage &store, const std::string &data) {
    std::stringstream ss;
    ss << data;
    
    // The XML parser references global state. Must guard this with a lock
    static std::mutex parseDocumentMutex;
    const std::lock_guard<std::mutex> lock(parseDocumentMutex);
    return *store.parseDocument(ss);
}

const Element& getDocumentRoot(const Document& document) {
    return *document.getRoot();
}

void parseDocumentAndRegisterRootElement(DocumentStorage &store, const std::string &data) {
    auto& doc = parseDocumentIntoStore(store, data);
    store.registerTag(doc.getRoot());
}

/// The processor specification's context data into `context`: a const read of the document's elements
/// and of `spaces`, so threads apply one document to their own databases at once.
void applyProcessorSpec(const AddrSpaceManager &spaces, const DocumentStorage &store, ContextDatabase &context) {
    // This logic lives in architecture.cc which is not exposed in libsla.
    const Element *element = store.getTag("processor_spec");
    if (element == (const Element*)0) {
        throw LowlevelError("No processor_spec tag found");
    }

    XmlDecode decoder(&spaces, element);
    uint4 elementId = decoder.openElement(ELEM_PROCESSOR_SPEC);
    for (;;) {
        uint4 subId = decoder.peekElement();
        if (subId == 0) {
            break;
        } else if (subId != ELEM_CONTEXT_DATA) {
            // Intentionally skipping non-context elements since this does not fully implement the processor spec
            // TODO There is not explicit logic for opening and closing an unknown element.
            // Build should include architecture.cc to at least ensure the elements are understood.
            decoder.openElement();
            decoder.closeElementSkipping(subId);
        } else {
            context.decodeFromSpec(decoder);
        }
    }
}

/// The specification's own decoder takes the defaults too, so a malformed processor specification fails the build.
void SleighProxy::parseProcessorConfig(const DocumentStorage &store) {
    applyProcessorSpec(*this, store, *context);
}

std::unique_ptr<std::string> SleighProxy::getRegisterNameProxy(AddrSpace *base, uintb off, int4 size) const {
    return std::unique_ptr<std::string>(new std::string(getRegisterName(base, off, size)));
}


std::unique_ptr<std::vector<RegisterVarnodeName>> SleighProxy::getAllRegistersProxy() const {
    std::map<VarnodeData, std::string> regmap;
    getAllRegisters(regmap);

    auto reglist = std::unique_ptr<std::vector<RegisterVarnodeName>>(new std::vector<RegisterVarnodeName>());
    for (auto &regmapEntry : regmap) {
        reglist->push_back(RegisterVarnodeName(regmapEntry));
    }

    return reglist;
}

/// The names of the language's user-defined p-code operations, indexed by the
/// identifier a CALLOTHER carries. `SleighBase` already keeps this list; without
/// an accessor a caller sees only the index, which names nothing on its own.
std::unique_ptr<std::vector<std::string>> SleighProxy::getUserOpNamesProxy() const {
    auto names = std::unique_ptr<std::vector<std::string>>(new std::vector<std::string>());
    getUserOpNames(*names);
    return names;
}

/// The byte modulo every instruction begins on, as the specification's
/// `define alignment` states it (1 where it states none).
int32_t SleighProxy::getAlignmentProxy() const {
    return getAlignment();
}

/// The commits the last p-code decode aimed at another address than its fall-through.
std::unique_ptr<std::vector<ContextTargetProxy>> DecoderProxy::getContextTargetsProxy() const {
    auto targets = std::unique_ptr<std::vector<ContextTargetProxy>>(new std::vector<ContextTargetProxy>());
    for (const ContextTarget &target : decoder.contextTargets()) {
        targets->push_back(ContextTargetProxy(target));
    }
    return targets;
}

/// Whether the last p-code decode committed context at its fall-through.
bool DecoderProxy::contextCommittedProxy() const {
    return decoder.contextCommitted();
}

/// The commits the last p-code decode wrote at its fall-through, in commit order.
std::unique_ptr<std::vector<ContextTargetProxy>> DecoderProxy::getContextCommitsProxy() const {
    auto commits = std::unique_ptr<std::vector<ContextTargetProxy>>(new std::vector<ContextTargetProxy>());
    for (const ContextTarget &commit : decoder.contextCommits()) {
        commits->push_back(ContextTargetProxy(commit));
    }
    return commits;
}

int32_t DecoderProxy::getContextSizeProxy() const {
    return context->getContextSize();
}

/// Ready the next decode at `addr` in the processor specification's context under the values a run
/// carries there, whatever any decode before wrote: the context is the caller's value (B2).
void DecoderProxy::beginProxy(const Address &addr, rust::Slice<const uint32_t> flowingValue,
                              rust::Slice<const uint32_t> flowingMask, rust::Slice<const uint32_t> fixedValue,
                              rust::Slice<const uint32_t> fixedMask) {
    if (written) {
        unique_ptr<ContextDatabase> fresh = construct_new_context();
        decoder.rebind(fresh.get());
        context = move(fresh);
        applyProcessorSpec(sleigh, processorSpec, *context);
        written = false;
    }
    int4 words = context->getContextSize();
    Address next = addr + 1;
    for (int4 i = 0; i < words && i < (int4)flowingMask.size(); ++i) {
        if (flowingMask[i] != 0) {
            context->setContextChangePoint(addr, i, flowingMask[i], flowingValue[i] & flowingMask[i]);
            written = true;
        }
    }
    for (int4 i = 0; i < words && i < (int4)fixedMask.size(); ++i) {
        if (fixedMask[i] == 0)
            continue;
        if (next.getOffset() < addr.getOffset())
            context->setContextChangePoint(addr, i, fixedMask[i], fixedValue[i] & fixedMask[i]);
        else
            context->setContextRegion(addr, next, i, fixedMask[i], fixedValue[i] & fixedMask[i]);
        written = true;
    }
    // An unwritten database still answers from the cached blob, so a run looks its context up once.
    if (written)
        decoder.invalidateContext();
    decoder.invalidateParseCache();
}

void SleighProxy::initializeFromSla(const std::string &sla) {
    std::stringstream slaStream(sla);

    // This is based on the code in Sleigh::initialize
    if (!isInitialized()) {
        sla::FormatDecode decoder(this);
        decoder.ingestStream(slaStream);
        decode(decoder);
    }

    if (isInitialized()) {
        // Dummy store, will not be accessed if initialized.
        // Still need to call Sleigh::initialize to finish initialization
        DocumentStorage store;
        initialize(store);
    } else {
        throw LowlevelError("Failed to initialize sleigh");
    }
}

void SleighProxy::initializeFromRawSla(const std::string &sla) {
    std::stringstream slaStream(sla);

    // This is based on the code in Sleigh::initialize
    if (!isInitialized()) {
        RawFormatDecode decoder(this);
        decoder.ingestStream(slaStream);
        decode(decoder);
    }

    if (isInitialized()) {
        // Dummy store, will not be accessed if initialized.
        // Still need to call Sleigh::initialize to finish initialization
        DocumentStorage store;
        initialize(store);
    } else {
        throw LowlevelError("Failed to initialize sleigh");
    }
}

/// Thrown by every Translate decode method of a SleighProxy, which threads share (D719).
static LowlevelError sharedSpecificationDecodes() {
    return LowlevelError("a shared Sleigh specification does not decode: decode through a DecoderProxy");
}

void SleighProxy::allowContextSet(bool val) const {
    throw sharedSpecificationDecodes();
}

int4 SleighProxy::instructionLength(const Address &baseaddr) const {
    throw sharedSpecificationDecodes();
}

int4 SleighProxy::oneInstruction(PcodeEmit &emit, const Address &baseaddr) const {
    throw sharedSpecificationDecodes();
}

int4 SleighProxy::printAssembly(AssemblyEmit &emit, const Address &baseaddr) const {
    throw sharedSpecificationDecodes();
}

int4 DecoderProxy::disassemblePcode(const RustLoadImage &loadImage, RustPcodeEmit &emit, const Address &baseaddr) {
    // The loader is stored in the loader proxy only for as long as this manager lives
    RustLoadImageManager manager { *loader.get(), loadImage };

    auto proxy = RustPcodeEmitProxy(emit);
    // A commit writes the database whether or not the build after it throws.
    struct Written {
        DecoderProxy &self;
        ~Written() { if (self.decoder.contextCommitted()) self.written = true; }
    } mark { *this };
    return decoder.oneInstruction(proxy, baseaddr);
}

int4 DecoderProxy::disassembleNative(const RustLoadImage &loadImage, RustAssemblyEmit &emit, const Address &baseaddr) {
    // The loader is stored in the loader proxy only for as long as this manager lives
    RustLoadImageManager manager { *loader.get(), loadImage };

    auto proxy = RustAssemblyEmitProxy(emit);
    return decoder.printAssembly(proxy, baseaddr);
}

RustLoadImageManager::RustLoadImageManager(RustLoadImageProxy &proxy, const RustLoadImage &loadImage)
    : proxy(proxy) {
    this->proxy.setInner(loadImage);
}

RustLoadImageManager::~RustLoadImageManager() {
    this->proxy.resetInner();
}

const int4 RawFormatDecode::IN_BUFFER_SIZE = 4096;

RawFormatDecode::RawFormatDecode(const AddrSpaceManager *spcManager)
  : PackedDecode(spcManager)
{
    inBuffer = new uint1[IN_BUFFER_SIZE];
}

RawFormatDecode::~RawFormatDecode(void) {
    delete[] inBuffer;
}


void RawFormatDecode::ingestStream(istream &s) {
    uint1 *outBuf;
    int4 outAvail = 0;
    while (true) {
        s.read((char *)inBuffer,IN_BUFFER_SIZE);
        int4 gcount = s.gcount();
        if (gcount == 0)
            break;
        int4 inAvail = gcount;
        do {
            if (outAvail == 0) {
                outBuf = allocateNextInputBuffer(0);
                outAvail = BUFFER_SIZE;
            }
            int4 copySize = std::min(outAvail, inAvail);
            memcpy(outBuf + (BUFFER_SIZE - outAvail), inBuffer + (gcount - inAvail), copySize);
            outAvail -= copySize;
            inAvail -= copySize;
        } while(outAvail == 0);
    }

    endIngest(BUFFER_SIZE - outAvail);
}
