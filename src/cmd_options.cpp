#include "cmd_options.h"

#include <iostream>
#include <filesystem>

namespace CryptoGuard {

ProgramOptions::ProgramOptions(): desc_("Allowed options") {
    desc_.add_options()("help", "produce help message")("command", po::value<std::string>(),
                                                        "specify a command: encrypt, decrypt, checksum")(
        "input", po::value<std::string>(), "specify path to input file")(
        "output", po::value<std::string>(), "specify path to output file")("password", po::value<std::string>(),
                                                                           "specify password");
}

ProgramOptions::~ProgramOptions() = default;

std::expected<bool, std::string> ProgramOptions::isValid(const std::string_view path) const noexcept {
    if(!std::filesystem::exists(path)) {
        return std::unexpected("File does not exist! User specified path to file: "s);
    }
    return true;
}

std::optional<std::string> ProgramOptions::Parse(const int argc, char** argv) {
    // Распаковка командной строки.
    po::positional_options_description opts;
    opts.add("command", 1).add("input", 1).add("output", 1).add("password", 1);
    po::variables_map args;
    po::store(boost::program_options::command_line_parser(argc, argv).options(desc_).positional(opts).run(), args);
    po::notify(args);

    std::stringstream ss;
    // Обработка опции '--help`.
    if(argc == 2) {
        if(args.contains("command") && args["command"].as<std::string>() == "checksum") {
            ss << "Invalid usage. 'checksum` command is expected to have one single argument.\nUsage: CryptoGuard "
                  "checksum <input_file>\n";
            throw std::invalid_argument(ss.str());
        }
        else if(!args.contains("help")) {
            ss << "Invalid argument. Expected '--help' command!";
            throw std::invalid_argument(ss.str());
        }
        ss << "Usage: CryptoGuard [options]\n";
        ss << desc_ << '\n';
        return ss.str();
    }
    else if(argc > 3) {
        if(!args.contains("command") || !args.contains("input") || !args.contains("output") ||
           !args.contains("password")) {
            ss << "Invalid usage. All obligatory options are expected to be used.\nUsage: CryptoGuard [options]\n"
               << desc_ << '\n';
            throw std::invalid_argument(ss.str());
        }
    }

    // Обработка остальных опций.
    if(!commandMapping_.contains(args["command"].as<std::string>())) {
        ss << "Command not found.\n";
        ss << "Usage: CryptoGuard [options]\n";
        ss << desc_ << '\n';
        throw std::invalid_argument(ss.str());
    }
    command_ = commandMapping_.at(args["command"s].as<std::string>());
    switch(command_) {
        case ProgramOptions::COMMAND_TYPE::ENCRYPT: {
            inputFile_    = args["input"s].as<std::string>();
            auto checkArg = isValid(inputFile_);
            if(!checkArg) {
                throw std::runtime_error(checkArg.error() + inputFile_);
            }
            outputFile_ = args["output"s].as<std::string>();
            checkArg    = std::move(isValid(outputFile_));
            if(!checkArg) {
                throw std::runtime_error(checkArg.error() + outputFile_);
            }
            password_ = args["password"].as<std::string>();
            break;
        }
        case ProgramOptions::COMMAND_TYPE::DECRYPT: {
            inputFile_    = args["input"s].as<std::string>();
            auto checkArg = isValid(inputFile_);
            if(!checkArg) {
                throw std::runtime_error(checkArg.error() + inputFile_);
            }
            outputFile_ = args["output"s].as<std::string>();
            checkArg    = std::move(isValid(outputFile_));
            if(!checkArg) {
                throw std::runtime_error(checkArg.error() + outputFile_);
            }
            password_ = args["password"].as<std::string>();
            break;
        }
        case ProgramOptions::COMMAND_TYPE::CHECKSUM: {
            inputFile_    = args["input"s].as<std::string>();
            auto checkArg = isValid(inputFile_);
            if(!checkArg) {
                throw std::runtime_error(checkArg.error() + inputFile_);
            }
            break;
        }
        default:
            break;
    }

    return {};
}

}  // namespace CryptoGuard
