#pragma once

#include <memory>

#include "error_handling.hh"
#include "rust/cxx.h"

#include "sleigh.hh"
#include "loadimage.hh"
#include "translate.hh"
#include "marshal.hh"

using namespace std;
using namespace ghidra;

class RustAssemblyEmit;

class RustAssemblyEmitProxy : public AssemblyEmit {
    RustAssemblyEmit &inner;

    public:
        RustAssemblyEmitProxy(RustAssemblyEmit &emit);
        void dump(const Address &addr, const std::string &mnemonic, const std::string &body) override;
};

class RustLoadImage;

class RustLoadImageProxy : public LoadImage {
    const RustLoadImage *inner;

    public:
        RustLoadImageProxy();
        void loadFill(uint1 *ptr,int4 size,const Address &addr) override;
        string getArchType() const override;
        void adjustVma(long adjust) override;
        void setInner(const RustLoadImage &inner) { this->inner = &inner; }
        void resetInner() { this->inner = nullptr; }
};

/// This class is responsible for managing the load image callback. When the disassembly function
/// is called the callback is set. On completion of the disassembly the callback is cleared.
class RustLoadImageManager final {
    RustLoadImageProxy &proxy;

    public:
        RustLoadImageManager(RustLoadImageProxy &proxy, const RustLoadImage &loadImage);
        ~RustLoadImageManager();
};

class RustPcodeEmit;

class RustPcodeEmitProxy : public PcodeEmit {
    RustPcodeEmit &inner;

    public:
        RustPcodeEmitProxy(RustPcodeEmit &emit);
        void dump(const Address &addr,OpCode opc,VarnodeData *outvar,VarnodeData *vars,int4 isize) override;
};

class RegisterVarnodeName {
    std::pair<VarnodeData, std::string> pair;

    public:
        RegisterVarnodeName(std::pair<VarnodeData, std::string> pair);
        const VarnodeData& getVarnode() const;
        const std::string& getName() const;
};

/// One commit a p-code decode aimed at another address than its fall-through, which Sleigh kept out of its context.
class ContextTargetProxy {
    ContextTarget target;

    public:
        ContextTargetProxy(const ContextTarget &target);
        const Address& getAddress() const;
        int32_t getWord() const;
        uint32_t getMask() const;
        uint32_t getValue() const;
        uint32_t getHeld() const;
        bool getFlow() const;
};

class RawFormatDecode : public PackedDecode {
  static const int4 IN_BUFFER_SIZE;
  uint1 *inBuffer;
public:
  RawFormatDecode(const AddrSpaceManager *spcManager);
  virtual ~RawFormatDecode();
  virtual void ingestStream(istream &s);
};

/// A compiled specification: once built, every method reachable from Rust is const and reads only tables
/// no decode writes, so threads share one. Each thread decodes through its own DecoderProxy.
class SleighProxy : public Sleigh {
    unique_ptr<RustLoadImageProxy> loader;
    unique_ptr<ContextDatabase> context;

    public:
        SleighProxy(unique_ptr<RustLoadImageProxy> loader, unique_ptr<ContextDatabase> context);
        void parseProcessorConfig(const DocumentStorage &store);
        std::unique_ptr<std::string> getRegisterNameProxy(AddrSpace *base, uintb off, int4 size) const;
        unique_ptr<vector<RegisterVarnodeName>> getAllRegistersProxy() const;
        unique_ptr<vector<string>> getUserOpNamesProxy() const;
        int32_t getAlignmentProxy() const;
        void initializeFromSla(const std::string &sla);
        void initializeFromRawSla(const std::string &sla);
        // A shared specification never decodes: these would write its own decoder from any thread.
        void allowContextSet(bool val) const final;
        int4 instructionLength(const Address &baseaddr) const final;
        int4 oneInstruction(PcodeEmit &emit, const Address &baseaddr) const final;
        int4 printAssembly(AssemblyEmit &emit, const Address &baseaddr) const final;
};

/// One thread's decoding with a shared SleighProxy: its loader, context database and SleighDecoder.
/// It reads the specification and its processor specification, which outlive it.
class DecoderProxy {
    const SleighProxy &sleigh;
    const DocumentStorage &processorSpec;
    unique_ptr<RustLoadImageProxy> loader;
    unique_ptr<ContextDatabase> context;
    SleighDecoder decoder;
    bool written;	///< The database holds more than the processor specification's context

    public:
        DecoderProxy(const SleighProxy &sleigh, const DocumentStorage &processorSpec);
        int4 disassemblePcode(const RustLoadImage &loadImage, RustPcodeEmit &emit, const Address &baseaddr);
        int4 disassembleNative(const RustLoadImage &loadImage, RustAssemblyEmit &emit, const Address &baseaddr);
        unique_ptr<vector<ContextTargetProxy>> getContextTargetsProxy() const;
        unique_ptr<vector<ContextTargetProxy>> getContextCommitsProxy() const;
        bool contextCommittedProxy() const;
        int32_t getContextSizeProxy() const;
        void beginProxy();
        void carryProxy(const Address &addr, rust::Slice<const uint32_t> flowingValue,
                        rust::Slice<const uint32_t> flowingMask, rust::Slice<const uint32_t> fixedValue,
                        rust::Slice<const uint32_t> fixedMask);
};

void applyProcessorSpec(const AddrSpaceManager &spaces, const DocumentStorage &store, ContextDatabase &context);
unique_ptr<SleighProxy> construct_new_sleigh(unique_ptr<ContextDatabase> context);
unique_ptr<DecoderProxy> construct_new_decoder(const SleighProxy &sleigh, const DocumentStorage &processorSpec);
unique_ptr<ContextDatabase> construct_new_context();

template<typename T, typename... Args>
T construct(Args... args) {
    return T(args...);
}

template<typename T, typename... Args>
unique_ptr<T> construct_new(Args... args) {
    return std::unique_ptr<T>(new T(std::forward<Args>(args)...));
}

void initialize_element_id();
void initialize_attribute_id();

unique_ptr<Address> getAddress(const VarnodeData &data);
uint4 getSize(const VarnodeData &data);
AddrSpace *getVarnodeSpace(const VarnodeData &data);
uint8 getVarnodeOffset(const VarnodeData &data);
const Document& parseDocumentIntoStore(DocumentStorage &store, const std::string &data);
const Element& getDocumentRoot(const Document& document);

void parseDocumentAndRegisterRootElement(DocumentStorage &store, const std::string &data);
