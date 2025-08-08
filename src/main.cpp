#include "cmd_options.h"
#include "crypto_guard_ctx.h"
#include <fstream>
#include <print>
#include <stdexcept>
#include <string>

int main(int argc, char *argv[]) {
    try {
        CryptoGuard::ProgramOptions options;
        options.Parse(argc, argv);

        CryptoGuard::CryptoGuardCtx cryptoCtx;

        using COMMAND_TYPE = CryptoGuard::ProgramOptions::COMMAND_TYPE;
        switch (options.GetCommand()) {
        case COMMAND_TYPE::ENCRYPT: {
            if (options.GetPassword().empty()) throw std::runtime_error("Password is required for encryption");
            std::ifstream inFile(options.GetInputFile(), std::ios::binary);
            if (!inFile) throw std::runtime_error("Failed to open input file");
            std::ofstream outFile(options.GetOutputFile(), std::ios::binary | std::ios::trunc);
            if (!outFile) throw std::runtime_error("Failed to open output file");

            cryptoCtx.EncryptFile(inFile, outFile, options.GetPassword());
            std::print("File encoded successfully\n");
            break;
        }

        case COMMAND_TYPE::DECRYPT: {
            if (options.GetPassword().empty()) throw std::runtime_error("Password is required for decryption");
            std::ifstream inFile(options.GetInputFile(), std::ios::binary);
            if (!inFile) throw std::runtime_error("Failed to open input file");
            std::ofstream outFile(options.GetOutputFile(), std::ios::binary | std::ios::trunc);
            if (!outFile) throw std::runtime_error("Failed to open output file");

            cryptoCtx.DecryptFile(inFile, outFile, options.GetPassword());
            std::print("File decoded successfully\n");
            break;
        }

        case COMMAND_TYPE::CHECKSUM: {
            std::ifstream inFile(options.GetInputFile(), std::ios::binary);
            if (!inFile) throw std::runtime_error("Failed to open input file");
            auto sum = cryptoCtx.CalculateChecksum(inFile);
            std::print("Checksum: {}\n", sum);
            break;
        }

        default:
            throw std::runtime_error{"Unsupported command"};
        }

    } catch (const std::exception &e) {
        std::print(std::cerr, "Error: {}\n", e.what());
        return 1;
    }

    return 0;
}