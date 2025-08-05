#pragma once

#include <boost/program_options.hpp>
#include <string>
#include <unordered_map>
#include <optional>
#include <expected>

namespace CryptoGuard {

namespace po = boost::program_options;
using namespace std::literals;

class ProgramOptions {
    public:
    ProgramOptions();
    ~ProgramOptions();

    enum class COMMAND_TYPE { ENCRYPT, DECRYPT, CHECKSUM };

    std::optional<std::string> Parse(int argc, char** argv);

    COMMAND_TYPE GetCommand() const noexcept {
        return command_;
    }
    std::string GetInputFile() const noexcept {
        return inputFile_;
    }
    std::string GetOutputFile() const noexcept {
        return outputFile_;
    }
    std::string GetPassword() const noexcept {
        return password_;
    }

    auto GetDescription() const noexcept {
        return desc_;
    }

    private:
    std::expected<bool, std::string> isValid(std::string_view path) const noexcept;

    COMMAND_TYPE command_;
    const std::unordered_map<std::string_view, COMMAND_TYPE> commandMapping_ = {
        {"encrypt", ProgramOptions::COMMAND_TYPE::ENCRYPT},
        {"decrypt", ProgramOptions::COMMAND_TYPE::DECRYPT},
        {"checksum", ProgramOptions::COMMAND_TYPE::CHECKSUM},
    };

    std::string inputFile_ {};
    std::string outputFile_ {};
    std::string password_ {};

    po::options_description desc_;
};

}  // namespace CryptoGuard
