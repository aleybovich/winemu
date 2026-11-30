package win

// processorFeature is IsProcessorFeaturePresent(f), also the
// ProcessorFeatures array of KUSER_SHARED_DATA. It agrees with the emulated
// CPUID (internal/cpu): a feature CPUID does not advertise is not reported.
// Features without a CPUID bit of their own (PAE and NX are part of 64-bit
// Windows, FASTFAIL of Windows 8) are as on every x64 Windows 10. MMX is
// advertised by CPUID and baseline x86-64, so it is reported although the
// register forms of MMX instructions are not executed (they raise #UD).
func processorFeature(f uint32) bool {
	switch f {
	case 2, // PF_COMPARE_EXCHANGE_DOUBLE (CX8)
		3,  // PF_MMX_INSTRUCTIONS_AVAILABLE
		6,  // PF_XMMI_INSTRUCTIONS_AVAILABLE (SSE)
		8,  // PF_RDTSC_INSTRUCTION_AVAILABLE
		9,  // PF_PAE_ENABLED
		10, // PF_XMMI64_INSTRUCTIONS_AVAILABLE (SSE2)
		12, // PF_NX_ENABLED
		13, // PF_SSE3_INSTRUCTIONS_AVAILABLE
		14, // PF_COMPARE_EXCHANGE128 (CX16)
		23, // PF_FASTFAIL_AVAILABLE
		36, // PF_SSSE3_INSTRUCTIONS_AVAILABLE
		37, // PF_SSE4_1_INSTRUCTIONS_AVAILABLE
		38, // PF_SSE4_2_INSTRUCTIONS_AVAILABLE
		42: // PF_ERMS_AVAILABLE
		return true
	}
	return false
}
