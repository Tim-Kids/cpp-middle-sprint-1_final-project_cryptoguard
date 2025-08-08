#include "crypto_guard_ctx.h"

#include <iostream>

namespace CryptoGuard {

void CryptoGuardCtx::EncryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    (void)inStream;
    (void)outStream;
    (void)password;
}

void CryptoGuardCtx::DecryptFile(std::iostream &inStream, std::iostream &outStream, std::string_view password) {
    (void)inStream;
    (void)outStream;
    (void)password;
}

std::string CryptoGuardCtx::CalculateChecksum(std::iostream &inStream) {
    (void)inStream;
    return "NOT_IMPLEMENTED";
}

}  // namespace CryptoGuard
