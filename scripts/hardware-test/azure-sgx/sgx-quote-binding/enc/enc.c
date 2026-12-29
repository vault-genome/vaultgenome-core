// SPDX-License-Identifier: AGPL-3.0-or-later
//
// enc.c: the quote-binding enclave.
//
// One ECALL: it takes 64 bytes from the host, calls
// oe_get_report(REMOTE_ATTESTATION, report_data, ...) so that the chip signs
// those very bytes, and returns the report in Open Enclave's wrapping.
//
// The report is in host memory (oe_host_malloc), so the host can read it after
// the ECALL.

#include <openenclave/enclave.h>
#include <stdlib.h>
#include <string.h>

#include "binding_t.h"

oe_result_t get_quote_with_report_data_ecall(
    const uint8_t* report_data,
    size_t report_data_size,
    uint8_t** report_buffer,
    size_t* report_buffer_size)
{
    oe_result_t result = OE_OK;
    uint8_t* enclave_report = NULL;
    size_t enclave_report_size = 0;
    uint8_t* host_report = NULL;

    if (!report_data || report_data_size != 64 ||
        !report_buffer || !report_buffer_size)
    {
        return OE_INVALID_PARAMETER;
    }

    *report_buffer = NULL;
    *report_buffer_size = 0;

    // The report is a 16-byte oe_report_header_t and then the SGX quote,
    // whose REPORT_DATA is the 64 bytes of the host.
    result = oe_get_report(
        OE_REPORT_FLAGS_REMOTE_ATTESTATION,
        report_data,
        report_data_size,
        NULL,  // opt_params
        0,
        &enclave_report,
        &enclave_report_size);

    if (result != OE_OK)
        goto exit;

    // Copy into host-shared memory so the host can read it after we return.
    host_report = (uint8_t*)oe_host_malloc(enclave_report_size);
    if (!host_report)
    {
        result = OE_OUT_OF_MEMORY;
        goto exit;
    }
    memcpy(host_report, enclave_report, enclave_report_size);

    *report_buffer = host_report;
    *report_buffer_size = enclave_report_size;
    host_report = NULL;  // ownership transferred to host

exit:
    if (enclave_report)
        oe_free_report(enclave_report);
    if (host_report)
        oe_host_free(host_report);
    return result;
}
