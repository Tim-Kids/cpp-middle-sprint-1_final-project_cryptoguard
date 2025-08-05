#include <iostream>
#include <memory>
#include <print>
#include <stdexcept>
#include <string>
#include <fstream>
#include <bitset>

#include "cmd_options.h"
#include "crypto_guard_ctx.h"

int main(int argc, char* argv[]) {
    try {
        std::unique_ptr<CryptoGuard::ProgramOptions> options = std::make_unique<CryptoGuard::ProgramOptions>();
        auto helpOrNothing                                   = options->Parse(argc, argv);
        if(helpOrNothing) {
            std::print(std::cout, "{}", *helpOrNothing);
        }
        std::unique_ptr<CryptoGuard::CryptoGuardCtx> cryptoCtx = std::make_unique<CryptoGuard::CryptoGuardCtx>();
        using COMMAND_TYPE                                     = CryptoGuard::ProgramOptions::COMMAND_TYPE;
        switch(options->GetCommand()) {
            case COMMAND_TYPE::ENCRYPT: {
                std::fstream iStream(options->GetInputFile(), std::ios::in | std::ios::binary);
                std::fstream oStream(options->GetOutputFile(), std::ios::out | std::ios::binary);
                if(!iStream || !oStream) {
                    throw std::runtime_error("Failed to open a file");
                }
                cryptoCtx->EncryptFile(iStream, oStream, options->GetPassword());

                std::print("File's been encrypted successfully!\n");
                break;
            }
            case COMMAND_TYPE::DECRYPT: {
                std::fstream iStream(options->GetInputFile(), std::ios::in | std::ios::binary);
                std::fstream oStream(options->GetOutputFile(), std::ios::out | std::ios::binary);
                if(!iStream || !oStream) {
                    throw std::runtime_error("Failed to open a file");
                }
                cryptoCtx->DecryptFile(iStream, oStream, options->GetPassword());
                std::print("File's been decrypted successfully!\n");
                break;
            }
            case COMMAND_TYPE::CHECKSUM: {
                std::fstream iStream(options->GetInputFile(), std::ios::in | std::ios::binary);
                if(!iStream) {
                    throw std::runtime_error("Failed to open a file");
                }
                auto hexHash = cryptoCtx->CalculateChecksum(iStream);
                std::print("Hash's been calculated successfully! Checksum: {}\n", hexHash);
                break;
            }
            default: {
                throw std::runtime_error {"Unsupported command!"};
            }
        }
    }
    catch(const std::exception& e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }
    catch(...) {
        std::cerr << "Exception of unknown type!\n";
    }
    return 0;
}
