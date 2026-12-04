/*
Copyright 2006 - 2022 Intel Corporation

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#ifdef WIN32
#include <winsock2.h>
#include <ws2tcpip.h>

#include <Windows.h>
#include <WinBase.h>
#endif

#include "duktape.h"
#include "ILibDuktape_Helpers.h"
#include "ILibDuktapeModSearch.h"
#include "ILibDuktape_DuplexStream.h"
#include "ILibDuktape_EventEmitter.h"
#include "ILibDuktape_Debugger.h"
#include "../microstack/ILibParsers.h"
#include "../microstack/ILibCrypto.h"
#include "../microstack/ILibRemoteLogging.h"

#ifdef _POSIX
	#ifdef __APPLE__
		#include <util.h>
	#else
		#include <termios.h>
	#endif
#endif


#define ILibDuktape_Timer_Ptrs					"\xFF_DuktapeTimer_PTRS"
#define ILibDuktape_Queue_Ptr					"\xFF_Queue"
#define ILibDuktape_Stream_Buffer				"\xFF_BUFFER"
#define ILibDuktape_Stream_ReadablePtr			"\xFF_ReadablePtr"
#define ILibDuktape_Stream_WritablePtr			"\xFF_WritablePtr"
#define ILibDuktape_Console_Destination			"\xFF_Console_Destination"
#define ILibDuktape_Console_LOG_Destination		"\xFF_Console_Destination"
#define ILibDuktape_Console_WARN_Destination	"\xFF_Console_WARN_Destination"
#define ILibDuktape_Console_ERROR_Destination	"\xFF_Console_ERROR_Destination"
#define ILibDuktape_Console_INFO_Level			"\xFF_Console_INFO_Level"
#define ILibDuktape_Console_SessionID			"\xFF_Console_SessionID"

#define ILibDuktape_DescriptorEvents_ChainLink	"\xFF_DescriptorEvents_ChainLink"
#define ILibDuktape_DescriptorEvents_Table		"\xFF_DescriptorEvents_Table"
#define ILibDuktape_DescriptorEvents_HTable		"\xFF_DescriptorEvents_HTable"
#define ILibDuktape_DescriptorEvents_CURRENT	"\xFF_DescriptorEvents_CURRENT"
#define ILibDuktape_DescriptorEvents_FD			"\xFF_DescriptorEvents_FD"
#define ILibDuktape_DescriptorEvents_Options	"\xFF_DescriptorEvents_Options"
#define ILibDuktape_DescriptorEvents_WaitHandle "\xFF_DescriptorEvents_WindowsWaitHandle"
#define ILibDuktape_ChainViewer_PromiseList		"\xFF_ChainViewer_PromiseList"
#define CP_ISO8859_1							28591

#define ILibDuktape_AltRequireTable				"\xFF_AltRequireTable"
#define ILibDuktape_AddCompressedModule(ctx, name, b64str) duk_push_global_object(ctx);duk_get_prop_string(ctx, -1, "addCompressedModule");duk_swap_top(ctx, -2);duk_push_string(ctx, name);duk_push_global_object(ctx);duk_get_prop_string(ctx, -1, "Buffer"); duk_remove(ctx, -2);duk_get_prop_string(ctx, -1, "from");duk_swap_top(ctx, -2);duk_push_string(ctx, b64str);duk_push_string(ctx, "base64");duk_pcall_method(ctx, 2);duk_pcall_method(ctx, 2);duk_pop(ctx);
#define ILibDuktape_AddCompressedModuleEx(ctx, name, b64str, stamp) duk_push_global_object(ctx);duk_get_prop_string(ctx, -1, "addCompressedModule");duk_swap_top(ctx, -2);duk_push_string(ctx, name);duk_push_global_object(ctx);duk_get_prop_string(ctx, -1, "Buffer"); duk_remove(ctx, -2);duk_get_prop_string(ctx, -1, "from");duk_swap_top(ctx, -2);duk_push_string(ctx, b64str);duk_push_string(ctx, "base64");duk_pcall_method(ctx, 2);duk_push_string(ctx,stamp);duk_pcall_method(ctx, 3);duk_pop(ctx);

extern void* _duk_get_first_object(void *ctx);
extern void* _duk_get_next_object(void *ctx, void *heapptr);
extern duk_ret_t ModSearchTable_Get(duk_context *ctx, duk_idx_t table, char *key, char *id);


typedef enum ILibDuktape_Console_DestinationFlags
{
	ILibDuktape_Console_DestinationFlags_DISABLED		= 0,
	ILibDuktape_Console_DestinationFlags_StdOut			= 1,
	ILibDuktape_Console_DestinationFlags_ServerConsole	= 2,
	ILibDuktape_Console_DestinationFlags_WebLog			= 4,
	ILibDuktape_Console_DestinationFlags_LogFile		= 8
}ILibDuktape_Console_DestinationFlags;

#ifdef WIN32
typedef struct ILibDuktape_DescriptorEvents_WindowsWaitHandle
{
	HANDLE waitHandle;
	HANDLE eventThread;
	void *chain;
	duk_context *ctx;
	void *object;
}ILibDuktape_DescriptorEvents_WindowsWaitHandle;
#endif

int g_displayStreamPipeMessages = 0;
int g_displayFinalizerMessages = 0;
extern int GenerateSHA384FileHash(char *filePath, char *fileHash);

duk_ret_t ILibDuktape_Pollyfills_Buffer_slice(duk_context *ctx)
{
	int nargs = duk_get_top(ctx);
	char *buffer;
	char *out;
	duk_size_t bufferLen;
	int offset = 0;
	duk_push_this(ctx);

	buffer = Duktape_GetBuffer(ctx, -1, &bufferLen);
	if (nargs >= 1)
	{
		offset = duk_require_int(ctx, 0);
		bufferLen -= offset;
	}
	if (nargs == 2)
	{
		bufferLen = (duk_size_t)duk_require_int(ctx, 1) - offset;
	}
	duk_push_fixed_buffer(ctx, bufferLen);
	out = Duktape_GetBuffer(ctx, -1, NULL);
	memcpy_s(out, bufferLen, buffer + offset, bufferLen);
	return 1;
}
duk_ret_t ILibDuktape_Polyfills_Buffer_randomFill(duk_context *ctx)
{
	int start, length;
	char *buffer;
	duk_size_t bufferLen;

	start = (int)(duk_get_top(ctx) == 0 ? 0 : duk_require_int(ctx, 0));
	length = (int)(duk_get_top(ctx) == 2 ? duk_require_int(ctx, 1) : -1);

	duk_push_this(ctx);
	buffer = (char*)Duktape_GetBuffer(ctx, -1, &bufferLen);
	if ((duk_size_t)length > bufferLen || length < 0)
	{
		length = (int)(bufferLen - start);
	}

	util_random(length, buffer + start);
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Buffer_toString(duk_context *ctx)
{
	int nargs = duk_get_top(ctx);
	char *buffer, *tmpBuffer;
	duk_size_t bufferLen = 0;
	char *cType;

	duk_push_this(ctx);									// [buffer]
	buffer = Duktape_GetBuffer(ctx, -1, &bufferLen);

	if (nargs == 0)
	{
		if (bufferLen == 0 || buffer == NULL)
		{
			duk_push_null(ctx);
		}
		else
		{
			char *end = (char*)memchr(buffer, 0, bufferLen);
			duk_push_lstring(ctx, buffer, end == NULL ? bufferLen : (duk_size_t)(end - buffer));
		}
	}
	else
	{
		cType = (char*)duk_require_string(ctx, 0);
		if (strcmp(cType, "base64") == 0)
		{
			duk_push_fixed_buffer(ctx, ILibBase64EncodeLength(bufferLen));
			tmpBuffer = Duktape_GetBuffer(ctx, -1, NULL);
			ILibBase64Encode((unsigned char*)buffer, (int)bufferLen, (unsigned char**)&tmpBuffer);
			duk_push_string(ctx, tmpBuffer);
		}
		else if (strcmp(cType, "hex") == 0)
		{
			duk_push_fixed_buffer(ctx, 1 + (bufferLen * 2));
			tmpBuffer = Duktape_GetBuffer(ctx, -1, NULL);
			util_tohex(buffer, (int)bufferLen, tmpBuffer);
			duk_push_string(ctx, tmpBuffer);
		}
		else if (strcmp(cType, "hex:") == 0)
		{
			duk_push_fixed_buffer(ctx, 1 + (bufferLen * 3));
			tmpBuffer = Duktape_GetBuffer(ctx, -1, NULL);
			util_tohex2(buffer, (int)bufferLen, tmpBuffer);
			duk_push_string(ctx, tmpBuffer);
		}
#ifdef WIN32
		else if (strcmp(cType, "utf16") == 0)
		{
			int sz = (MultiByteToWideChar(CP_UTF8, 0, buffer, (int)bufferLen, NULL, 0) * 2);
			WCHAR* b = duk_push_fixed_buffer(ctx, sz);
			duk_push_buffer_object(ctx, -1, 0, sz, DUK_BUFOBJ_NODEJS_BUFFER);
			MultiByteToWideChar(CP_UTF8, 0, buffer, (int)bufferLen, b, sz / 2);
		}
#endif
		else
		{
			return(ILibDuktape_Error(ctx, "Unrecognized parameter"));
		}
	}
	return 1;
}
duk_ret_t ILibDuktape_Polyfills_Buffer_from(duk_context *ctx)
{
	int nargs = duk_get_top(ctx);
	char *str;
	duk_size_t strlength;
	char *encoding;
	char *buffer;
	size_t bufferLen;

	if (nargs == 1)
	{
		str = (char*)duk_get_lstring(ctx, 0, &strlength);
		buffer = duk_push_fixed_buffer(ctx, strlength);
		memcpy_s(buffer, strlength, str, strlength);
		duk_push_buffer_object(ctx, -1, 0, strlength, DUK_BUFOBJ_NODEJS_BUFFER);
		return(1);
	}
	else if(!(nargs == 2 && duk_is_string(ctx, 0) && duk_is_string(ctx, 1)))
	{
		return(ILibDuktape_Error(ctx, "usage not supported yet"));
	}

	str = (char*)duk_get_lstring(ctx, 0, &strlength);
	encoding = (char*)duk_require_string(ctx, 1);

	if (strcmp(encoding, "base64") == 0)
	{
		// Base64		
		buffer = duk_push_fixed_buffer(ctx, ILibBase64DecodeLength(strlength));
		bufferLen = ILibBase64Decode((unsigned char*)str, (int)strlength, (unsigned char**)&buffer);
		duk_push_buffer_object(ctx, -1, 0, bufferLen, DUK_BUFOBJ_NODEJS_BUFFER);
	}
	else if (strcmp(encoding, "hex") == 0)
	{		
		if (ILibString_StartsWith(str, (int)strlength, "0x", 2) != 0)
		{
			str += 2;
			strlength -= 2;
		}
		buffer = duk_push_fixed_buffer(ctx, strlength / 2);
		bufferLen = util_hexToBuf(str, (int)strlength, buffer);
		duk_push_buffer_object(ctx, -1, 0, bufferLen, DUK_BUFOBJ_NODEJS_BUFFER);
	}
	else if (strcmp(encoding, "utf8") == 0)
	{
		str = (char*)duk_get_lstring(ctx, 0, &strlength);
		buffer = duk_push_fixed_buffer(ctx, strlength);
		memcpy_s(buffer, strlength, str, strlength);
		duk_push_buffer_object(ctx, -1, 0, strlength, DUK_BUFOBJ_NODEJS_BUFFER);
		return(1);
	}
	else if (strcmp(encoding, "binary") == 0)
	{
		str = (char*)duk_get_lstring(ctx, 0, &strlength);

#ifdef WIN32
		int r = MultiByteToWideChar(CP_UTF8, 0, (LPCCH)str, (int)strlength, NULL, 0);
		buffer = duk_push_fixed_buffer(ctx, 2 + (2 * r));
		strlength = (duk_size_t)MultiByteToWideChar(CP_UTF8, 0, (LPCCH)str, (int)strlength, (LPWSTR)buffer, r + 1);
		r = (int)WideCharToMultiByte(CP_ISO8859_1, 0, (LPCWCH)buffer, (int)strlength, NULL, 0, NULL, FALSE);
		duk_push_fixed_buffer(ctx, r);
		WideCharToMultiByte(CP_ISO8859_1, 0, (LPCWCH)buffer, (int)strlength, (LPSTR)Duktape_GetBuffer(ctx, -1, NULL), r, NULL, FALSE);
		duk_push_buffer_object(ctx, -1, 0, r, DUK_BUFOBJ_NODEJS_BUFFER);
#else
		duk_eval_string(ctx, "Buffer.fromBinary");	// [func]
		duk_dup(ctx, 0);
		duk_call(ctx, 1);
#endif
	}
	else
	{
		return(ILibDuktape_Error(ctx, "unsupported encoding"));
	}
	return 1;
}
duk_ret_t ILibDuktape_Polyfills_Buffer_readInt32BE(duk_context *ctx)
{
	int offset = duk_require_int(ctx, 0);
	char *buffer;
	duk_size_t bufferLen;

	duk_push_this(ctx);
	buffer = Duktape_GetBuffer(ctx, -1, &bufferLen);

	duk_push_int(ctx, ntohl((int)ILibUnaligned_Read32(buffer + offset)));
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Buffer_alloc(duk_context *ctx)
{
	int sz = duk_require_int(ctx, 0);
	int fill = 0;

	if (duk_is_number(ctx, 1)) { fill = duk_require_int(ctx, 1); }

	duk_push_fixed_buffer(ctx, sz);
	char *buffer = Duktape_GetBuffer(ctx, -1, NULL);
	memset(buffer, fill, sz);
	duk_push_buffer_object(ctx, -1, 0, sz, DUK_BUFOBJ_NODEJS_BUFFER);
	return(1);
}

void ILibDuktape_Polyfills_Buffer(duk_context *ctx)
{
	char extras[] =
		"Object.defineProperty(Buffer.prototype, \"swap32\",\
	{\
		value: function swap32()\
		{\
			var a = this.readUInt16BE(0);\
			var b = this.readUInt16BE(2);\
			this.writeUInt16LE(a, 2);\
			this.writeUInt16LE(b, 0);\
			return(this);\
		}\
	});";
	duk_eval_string(ctx, extras); duk_pop(ctx);

#ifdef _POSIX
	char fromBinary[] =
		"Object.defineProperty(Buffer, \"fromBinary\",\
		{\
			get: function()\
			{\
				return((function fromBinary(str)\
						{\
							var child = require('child_process').execFile('/usr/bin/iconv', ['iconv', '-c','-f', 'UTF-8', '-t', 'CP819']);\
							child.stdout.buf = Buffer.alloc(0);\
							child.stdout.on('data', function(c) { this.buf = Buffer.concat([this.buf, c]); });\
							child.stdin.write(str);\
							child.stderr.on('data', function(c) { });\
							child.stdin.end();\
							child.waitExit();\
							return(child.stdout.buf);\
						}));\
			}\
		});";
	duk_eval_string_noresult(ctx, fromBinary);

#endif

	// Polyfill Buffer.from()
	duk_get_prop_string(ctx, -1, "Buffer");											// [g][Buffer]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Buffer_from, DUK_VARARGS);		// [g][Buffer][func]
	duk_put_prop_string(ctx, -2, "from");											// [g][Buffer]
	duk_pop(ctx);																	// [g]

	// Polyfill Buffer.alloc() for Node Buffers)
	duk_get_prop_string(ctx, -1, "Buffer");											// [g][Buffer]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Buffer_alloc, DUK_VARARGS);		// [g][Buffer][func]
	duk_put_prop_string(ctx, -2, "alloc");											// [g][Buffer]
	duk_pop(ctx);																	// [g]


	// Polyfill Buffer.toString() for Node Buffers
	duk_get_prop_string(ctx, -1, "Buffer");											// [g][Buffer]
	duk_get_prop_string(ctx, -1, "prototype");										// [g][Buffer][prototype]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Buffer_toString, DUK_VARARGS);	// [g][Buffer][prototype][func]
	duk_put_prop_string(ctx, -2, "toString");										// [g][Buffer][prototype]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Buffer_randomFill, DUK_VARARGS);	// [g][Buffer][prototype][func]
	duk_put_prop_string(ctx, -2, "randomFill");										// [g][Buffer][prototype]
	duk_pop_2(ctx);																	// [g]
}
duk_ret_t ILibDuktape_Polyfills_String_startsWith(duk_context *ctx)
{
	duk_size_t tokenLen;
	char *token = Duktape_GetBuffer(ctx, 0, &tokenLen);
	char *buffer;
	duk_size_t bufferLen;

	duk_push_this(ctx);
	buffer = Duktape_GetBuffer(ctx, -1, &bufferLen);

	if (ILibString_StartsWith(buffer, (int)bufferLen, token, (int)tokenLen) != 0)
	{
		duk_push_true(ctx);
	}
	else
	{
		duk_push_false(ctx);
	}

	return 1;
}
duk_ret_t ILibDuktape_Polyfills_String_endsWith(duk_context *ctx)
{
	duk_size_t tokenLen;
	char *token = Duktape_GetBuffer(ctx, 0, &tokenLen);
	char *buffer;
	duk_size_t bufferLen;

	duk_push_this(ctx);
	buffer = Duktape_GetBuffer(ctx, -1, &bufferLen);
	
	if (ILibString_EndsWith(buffer, (int)bufferLen, token, (int)tokenLen) != 0)
	{
		duk_push_true(ctx);
	}
	else
	{
		duk_push_false(ctx);
	}

	return 1;
}
duk_ret_t ILibDuktape_Polyfills_String_padStart(duk_context *ctx)
{
	int totalLen = (int)duk_require_int(ctx, 0);

	duk_size_t padcharLen;
	duk_size_t bufferLen;

	char *padchars;
	if (duk_get_top(ctx) > 1)
	{
		padchars = (char*)duk_get_lstring(ctx, 1, &padcharLen);
	}
	else
	{
		padchars = " ";
		padcharLen = 1;
	}

	duk_push_this(ctx);
	char *buffer = Duktape_GetBuffer(ctx, -1, &bufferLen);

	if ((int)bufferLen > totalLen)
	{
		duk_push_lstring(ctx, buffer, bufferLen);
		return(1);
	}
	else
	{
		duk_size_t needs = totalLen - bufferLen;

		duk_push_array(ctx);											// [array]
		while(needs > 0)
		{
			if (needs > padcharLen)
			{
				duk_push_string(ctx, padchars);							// [array][pad]
				duk_put_prop_index(ctx, -2, (duk_uarridx_t)duk_get_length(ctx, -2));	// [array]
				needs -= padcharLen;
			}
			else
			{
				duk_push_lstring(ctx, padchars, needs);					// [array][pad]
				duk_put_prop_index(ctx, -2, (duk_uarridx_t)duk_get_length(ctx, -2));	// [array]
				needs = 0;
			}
		}
		duk_push_lstring(ctx, buffer, bufferLen);						// [array][pad]
		duk_put_prop_index(ctx, -2, (duk_uarridx_t)duk_get_length(ctx, -2));			// [array]
		duk_get_prop_string(ctx, -1, "join");							// [array][join]
		duk_swap_top(ctx, -2);											// [join][this]
		duk_push_string(ctx, "");										// [join][this]['']
		duk_call_method(ctx, 1);										// [result]
		return(1);
	}
}
duk_ret_t ILibDuktape_Polyfills_Array_includes(duk_context *ctx)
{
	duk_push_this(ctx);										// [array]
	uint32_t count = (uint32_t)duk_get_length(ctx, -1);
	uint32_t i;
	for (i = 0; i < count; ++i)
	{
		duk_get_prop_index(ctx, -1, (duk_uarridx_t)i);		// [array][val1]
		duk_dup(ctx, 0);									// [array][val1][val2]
		if (duk_equals(ctx, -2, -1))
		{
			duk_push_true(ctx);
			return(1);
		}
		else
		{
			duk_pop_2(ctx);									// [array]
		}
	}
	duk_push_false(ctx);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Array_partialIncludes(duk_context *ctx)
{
	duk_size_t inLen;
	char *inStr = (char*)duk_get_lstring(ctx, 0, &inLen);
	duk_push_this(ctx);										// [array]
	uint32_t count = (uint32_t)duk_get_length(ctx, -1);
	uint32_t i;
	duk_size_t tmpLen;
	char *tmp;
	for (i = 0; i < count; ++i)
	{
		tmp = Duktape_GetStringPropertyIndexValueEx(ctx, -1, i, "", &tmpLen);
		if (inLen > 0 && inLen <= tmpLen && strncmp(inStr, tmp, inLen) == 0)
		{
			duk_push_int(ctx, i);
			return(1);
		}
	}
	duk_push_int(ctx, -1);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Array_find(duk_context *ctx)
{
	duk_push_this(ctx);								// [array]
	duk_prepare_method_call(ctx, -1, "findIndex");	// [array][findIndex][this]
	duk_dup(ctx, 0);								// [array][findIndex][this][func]
	duk_call_method(ctx, 1);						// [array][result]
	if (duk_get_int(ctx, -1) == -1) { duk_push_undefined(ctx); return(1); }
	duk_get_prop(ctx, -2);							// [element]
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Array_findIndex(duk_context *ctx)
{
	duk_idx_t nargs = duk_get_top(ctx);
	duk_push_this(ctx);								// [array]

	duk_size_t sz = duk_get_length(ctx, -1);
	duk_uarridx_t i;

	for (i = 0; i < sz; ++i)
	{
		duk_dup(ctx, 0);							// [array][func]
		if (nargs > 1 && duk_is_function(ctx, 1))
		{
			duk_dup(ctx, 1);						// [array][func][this]
		}
		else
		{
			duk_push_this(ctx);						// [array][func][this]
		}
		duk_get_prop_index(ctx, -3, i);				// [array][func][this][element]
		duk_push_uint(ctx, i);						// [array][func][this][element][index]
		duk_push_this(ctx);							// [array][func][this][element][index][array]
		duk_call_method(ctx, 3);					// [array][ret]
		if (!duk_is_undefined(ctx, -1) && duk_is_boolean(ctx, -1) && duk_to_boolean(ctx, -1) != 0)
		{
			duk_push_uint(ctx, i);
			return(1);
		}
		duk_pop(ctx);								// [array]
	}
	duk_push_int(ctx, -1);
	return(1);
}
void ILibDuktape_Polyfills_Array(duk_context *ctx)
{
	duk_get_prop_string(ctx, -1, "Array");											// [Array]
	duk_get_prop_string(ctx, -1, "prototype");										// [Array][proto]

	// Polyfill 'Array.includes'
	ILibDuktape_CreateProperty_InstanceMethod_SetEnumerable(ctx, "includes", ILibDuktape_Polyfills_Array_includes, 1, 0);

	// Polyfill 'Array.partialIncludes'
	ILibDuktape_CreateProperty_InstanceMethod_SetEnumerable(ctx, "partialIncludes", ILibDuktape_Polyfills_Array_partialIncludes, 1, 0);

	// Polyfill 'Array.find'
	ILibDuktape_CreateProperty_InstanceMethod_SetEnumerable(ctx, "find", ILibDuktape_Polyfills_Array_find, 1, 0);

	// Polyfill 'Array.findIndex'
	ILibDuktape_CreateProperty_InstanceMethod_SetEnumerable(ctx, "findIndex", ILibDuktape_Polyfills_Array_findIndex, DUK_VARARGS, 0);
	duk_pop_2(ctx);																	// ...
}
duk_ret_t ILibDuktape_Polyfills_String_splitEx(duk_context *ctx)
{
	duk_ret_t ret = 1;

	if (duk_is_null_or_undefined(ctx, 0))
	{
		duk_push_array(ctx);		// [array]
		duk_push_this(ctx);			// [array][string]
		duk_array_push(ctx, -2);	// [array]
	}
	else if (duk_is_string(ctx, 0))
	{
		const char *delim, *str;
		duk_size_t delimLen, strLen;

		duk_push_this(ctx);
		delim = duk_to_lstring(ctx, 0, &delimLen);
		str = duk_to_lstring(ctx, -1, &strLen);

		parser_result *pr = ILibParseStringAdv(str, 0, strLen, delim, delimLen);
		parser_result_field *f = pr->FirstResult;

		duk_push_array(ctx);
		while (f != NULL)
		{
			duk_push_lstring(ctx, f->data, f->datalength);
			duk_array_push(ctx, -2);
			f = f->NextResult;
		}

		ILibDestructParserResults(pr);
	}
	else
	{
		ret = ILibDuktape_Error(ctx, "Invalid Arguments");
	}
	return(ret);
}
void ILibDuktape_Polyfills_String(duk_context *ctx)
{
	// Polyfill 'String.startsWith'
	duk_get_prop_string(ctx, -1, "String");											// [string]
	duk_get_prop_string(ctx, -1, "prototype");										// [string][proto]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_String_startsWith, DUK_VARARGS);	// [string][proto][func]
	duk_put_prop_string(ctx, -2, "startsWith");										// [string][proto]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_String_endsWith, DUK_VARARGS);	// [string][proto][func]
	duk_put_prop_string(ctx, -2, "endsWith");										// [string][proto]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_String_padStart, DUK_VARARGS);	// [string][proto][func]
	duk_put_prop_string(ctx, -2, "padStart");										// [string][proto]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_String_splitEx, DUK_VARARGS);	// [string][proto][func]
	duk_put_prop_string(ctx, -2, "splitEx");										// [string][proto]
	duk_pop_2(ctx);
}
duk_ret_t ILibDuktape_Polyfills_Console_log(duk_context *ctx)
{
	int numargs = duk_get_top(ctx);
	int i, x;
	duk_size_t strLen;
	char *str;
	char *PREFIX = NULL;
	char *DESTINATION = NULL;
	duk_push_current_function(ctx);
	ILibDuktape_LogTypes logType = (ILibDuktape_LogTypes)Duktape_GetIntPropertyValue(ctx, -1, "logType", ILibDuktape_LogType_Normal);
	switch (logType)
	{
		case ILibDuktape_LogType_Warn:
			PREFIX = (char*)"WARNING: "; // LENGTH MUST BE <= 9
			DESTINATION = ILibDuktape_Console_WARN_Destination;
			break;
		case ILibDuktape_LogType_Error:
			PREFIX = (char*)"ERROR: "; // LENGTH MUST BE <= 9
			DESTINATION = ILibDuktape_Console_ERROR_Destination;
			break;
		case ILibDuktape_LogType_Info1:
		case ILibDuktape_LogType_Info2:
		case ILibDuktape_LogType_Info3:
			duk_push_this(ctx);
			i = Duktape_GetIntPropertyValue(ctx, -1, ILibDuktape_Console_INFO_Level, 0);
			duk_pop(ctx);
			PREFIX = NULL;
			if (i >= (((int)logType + 1) - (int)ILibDuktape_LogType_Info1))
			{
				DESTINATION = ILibDuktape_Console_LOG_Destination;
			}
			else
			{
				return(0);
			}
			break;
		default:
			PREFIX = NULL;
			DESTINATION = ILibDuktape_Console_LOG_Destination;
			break;
	}
	duk_pop(ctx);

	// Calculate total length of string
	strLen = 0;
	strLen += snprintf(NULL, 0, "%s", PREFIX != NULL ? PREFIX : "");
	for (i = 0; i < numargs; ++i)
	{
		if (duk_is_string(ctx, i))
		{
			strLen += snprintf(NULL, 0, "%s%s", (i == 0 ? "" : ", "), duk_require_string(ctx, i));
		}
		else
		{
			duk_dup(ctx, i);
			if (strcmp("[object Object]", duk_to_string(ctx, -1)) == 0)
			{
				duk_pop(ctx);
				duk_dup(ctx, i);
				strLen += snprintf(NULL, 0, "%s", (i == 0 ? "{" : ", {"));
				duk_enum(ctx, -1, DUK_ENUM_OWN_PROPERTIES_ONLY);
				int propNum = 0;
				while (duk_next(ctx, -1, 1))
				{
					strLen += snprintf(NULL, 0, "%s%s: %s", ((propNum++ == 0) ? " " : ", "), (char*)duk_to_string(ctx, -2), (char*)duk_to_string(ctx, -1));
					duk_pop_2(ctx);
				}
				duk_pop(ctx);
				strLen += snprintf(NULL, 0, " }");
			}
			else
			{
				strLen += snprintf(NULL, 0, "%s%s", (i == 0 ? "" : ", "), duk_to_string(ctx, -1));
			}
		}
	}
	strLen += snprintf(NULL, 0, "\n");
	strLen += 1;

	str = Duktape_PushBuffer(ctx, strLen);
	x = 0;
	for (i = 0; i < numargs; ++i)
	{
		if (duk_is_string(ctx, i))
		{
			x += sprintf_s(str + x, strLen - x, "%s%s", (i == 0 ? "" : ", "), duk_require_string(ctx, i));
		}
		else
		{
			duk_dup(ctx, i);
			if (strcmp("[object Object]", duk_to_string(ctx, -1)) == 0)
			{
				duk_pop(ctx);
				duk_dup(ctx, i);
				x += sprintf_s(str+x, strLen - x, "%s", (i == 0 ? "{" : ", {"));
				duk_enum(ctx, -1, DUK_ENUM_OWN_PROPERTIES_ONLY);
				int propNum = 0;
				while (duk_next(ctx, -1, 1))
				{
					x += sprintf_s(str + x, strLen - x, "%s%s: %s", ((propNum++ == 0) ? " " : ", "), (char*)duk_to_string(ctx, -2), (char*)duk_to_string(ctx, -1));
					duk_pop_2(ctx);
				}
				duk_pop(ctx);
				x += sprintf_s(str + x, strLen - x, " }");
			}
			else
			{
				x += sprintf_s(str + x, strLen - x, "%s%s", (i == 0 ? "" : ", "), duk_to_string(ctx, -1));
			}
		}
	}
	x += sprintf_s(str + x, strLen - x, "\n");

	duk_push_this(ctx);		// [console]
	int dest = Duktape_GetIntPropertyValue(ctx, -1, DESTINATION, ILibDuktape_Console_DestinationFlags_StdOut);

	if ((dest & ILibDuktape_Console_DestinationFlags_StdOut) == ILibDuktape_Console_DestinationFlags_StdOut)
	{
#ifdef WIN32
		DWORD writeLen;
		WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), (void*)str, x, &writeLen, NULL);
#else
		ignore_result(write(STDOUT_FILENO, str, x));
#endif
	}
	if ((dest & ILibDuktape_Console_DestinationFlags_WebLog) == ILibDuktape_Console_DestinationFlags_WebLog)
	{
		ILibRemoteLogging_printf(ILibChainGetLogger(Duktape_GetChain(ctx)), ILibRemoteLogging_Modules_Microstack_Generic, ILibRemoteLogging_Flags_VerbosityLevel_1, "%s", str);
	}
	if ((dest & ILibDuktape_Console_DestinationFlags_ServerConsole) == ILibDuktape_Console_DestinationFlags_ServerConsole)
	{
		if (duk_peval_string(ctx, "require('MeshAgent');") == 0)
		{
			duk_get_prop_string(ctx, -1, "SendCommand");	// [console][agent][SendCommand]
			duk_swap_top(ctx, -2);							// [console][SendCommand][this]
			duk_push_object(ctx);							// [console][SendCommand][this][options]
			duk_push_string(ctx, "msg"); duk_put_prop_string(ctx, -2, "action");
			duk_push_string(ctx, "console"); duk_put_prop_string(ctx, -2, "type");
			duk_push_string(ctx, str); duk_put_prop_string(ctx, -2, "value");
			if (duk_has_prop_string(ctx, -4, ILibDuktape_Console_SessionID))
			{
				duk_get_prop_string(ctx, -4, ILibDuktape_Console_SessionID);
				duk_put_prop_string(ctx, -2, "sessionid");
			}
			duk_call_method(ctx, 1);
		}
	}
	if ((dest & ILibDuktape_Console_DestinationFlags_LogFile) == ILibDuktape_Console_DestinationFlags_LogFile)
	{
		duk_size_t pathLen;
		char *path;
		char *tmp = (char*)ILibMemory_SmartAllocate(x + 32);
		int tmpx = ILibGetLocalTime(tmp + 1, (int)ILibMemory_Size(tmp) - 1) + 1;
		tmp[0] = '[';
		tmp[tmpx] = ']';
		tmp[tmpx + 1] = ':';
		tmp[tmpx + 2] = ' ';
		memcpy_s(tmp + tmpx + 3, ILibMemory_Size(tmp) - tmpx - 3, str, x);
		duk_eval_string(ctx, "require('fs');");
		duk_get_prop_string(ctx, -1, "writeFileSync");						// [fs][writeFileSync]
		duk_swap_top(ctx, -2);												// [writeFileSync][this]
		duk_push_heapptr(ctx, ILibDuktape_GetProcessObject(ctx));			// [writeFileSync][this][process]
		duk_get_prop_string(ctx, -1, "execPath");							// [writeFileSync][this][process][execPath]
		path = (char*)duk_get_lstring(ctx, -1, &pathLen);
		if (path != NULL)
		{
			if (ILibString_EndsWithEx(path, (int)pathLen, ".exe", 4, 0))
			{
				duk_get_prop_string(ctx, -1, "substring");						// [writeFileSync][this][process][execPath][substring]
				duk_swap_top(ctx, -2);											// [writeFileSync][this][process][substring][this]
				duk_push_int(ctx, 0);											// [writeFileSync][this][process][substring][this][0]
				duk_push_int(ctx, (int)(pathLen - 4));							// [writeFileSync][this][process][substring][this][0][len]
				duk_call_method(ctx, 2);										// [writeFileSync][this][process][path]
			}
			duk_get_prop_string(ctx, -1, "concat");								// [writeFileSync][this][process][path][concat]
			duk_swap_top(ctx, -2);												// [writeFileSync][this][process][concat][this]
			duk_push_string(ctx, ".jlog");										// [writeFileSync][this][process][concat][this][.jlog]
			duk_call_method(ctx, 1);											// [writeFileSync][this][process][logPath]
			duk_remove(ctx, -2);												// [writeFileSync][this][logPath]
			duk_push_string(ctx, tmp);											// [writeFileSync][this][logPath][log]
			duk_push_object(ctx);												// [writeFileSync][this][logPath][log][options]
			duk_push_string(ctx, "a"); duk_put_prop_string(ctx, -2, "flags");
			duk_pcall_method(ctx, 3);
		}
		ILibMemory_Free(tmp);
	}
	return 0;
}
duk_ret_t ILibDuktape_Polyfills_Console_enableWebLog(duk_context *ctx)
{
#ifdef _REMOTELOGGING
	void *chain = Duktape_GetChain(ctx);
	int port = duk_require_int(ctx, 0);
	duk_size_t pLen;
	if (duk_peval_string(ctx, "process.argv0") != 0) { return(ILibDuktape_Error(ctx, "console.enableWebLog(): Couldn't fetch argv0")); }
	char *p = (char*)duk_get_lstring(ctx, -1, &pLen);
	if (ILibString_EndsWith(p, (int)pLen, ".js", 3) != 0)
	{
		memcpy_s(ILibScratchPad2, sizeof(ILibScratchPad2), p, pLen - 3);
		sprintf_s(ILibScratchPad2 + (pLen - 3), sizeof(ILibScratchPad2) - 3, ".wlg");
	}
	else if (ILibString_EndsWith(p, (int)pLen, ".exe", 3) != 0)
	{
		memcpy_s(ILibScratchPad2, sizeof(ILibScratchPad2), p, pLen - 4);
		sprintf_s(ILibScratchPad2 + (pLen - 3), sizeof(ILibScratchPad2) - 4, ".wlg");
	}
	else
	{
		sprintf_s(ILibScratchPad2, sizeof(ILibScratchPad2), "%s.wlg", p);
	}
	ILibStartDefaultLoggerEx(chain, (unsigned short)port, ILibScratchPad2);
#endif
	return (0);
}
duk_ret_t ILibDuktape_Polyfills_Console_displayStreamPipe_getter(duk_context *ctx)
{
	duk_push_int(ctx, g_displayStreamPipeMessages);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Console_displayStreamPipe_setter(duk_context *ctx)
{
	g_displayStreamPipeMessages = duk_require_int(ctx, 0);
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_displayFinalizer_getter(duk_context *ctx)
{
	duk_push_int(ctx, g_displayFinalizerMessages);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Console_displayFinalizer_setter(duk_context *ctx)
{
	g_displayFinalizerMessages = duk_require_int(ctx, 0);
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_logRefCount(duk_context *ctx)
{
	duk_push_global_object(ctx); duk_get_prop_string(ctx, -1, "console");	// [g][console]
	duk_get_prop_string(ctx, -1, "log");									// [g][console][log]
	duk_swap_top(ctx, -2);													// [g][log][this]
	duk_push_sprintf(ctx, "Reference Count => %s[%p]:%d\n", Duktape_GetStringPropertyValue(ctx, 0, ILibDuktape_OBJID, "UNKNOWN"), duk_require_heapptr(ctx, 0), ILibDuktape_GetReferenceCount(ctx, 0) - 1);
	duk_call_method(ctx, 1);
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_setDestination(duk_context *ctx)
{
	int nargs = duk_get_top(ctx);
	int dest = duk_require_int(ctx, 0);

	duk_push_this(ctx);						// console
	if ((dest & ILibDuktape_Console_DestinationFlags_ServerConsole) == ILibDuktape_Console_DestinationFlags_ServerConsole)
	{
		// Mesh Server Console
		if (duk_peval_string(ctx, "require('MeshAgent');") != 0) { return(ILibDuktape_Error(ctx, "Unable to set destination to Mesh Console ")); }
		duk_pop(ctx);
		if (nargs > 1)
		{
			duk_dup(ctx, 1);
			duk_put_prop_string(ctx, -2, ILibDuktape_Console_SessionID);
		}
		else
		{
			duk_del_prop_string(ctx, -1, ILibDuktape_Console_SessionID);
		}
	}
	duk_dup(ctx, 0);
	duk_put_prop_string(ctx, -2, ILibDuktape_Console_Destination);
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_setInfoLevel(duk_context *ctx)
{
	int val = duk_require_int(ctx, 0);
	if (val < 0) { return(ILibDuktape_Error(ctx, "Invalid Info Level: %d", val)); }

	duk_push_this(ctx);
	duk_push_int(ctx, val);
	duk_put_prop_string(ctx, -2, ILibDuktape_Console_INFO_Level);

	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_getInfoLevel(duk_context *ctx)
{
	duk_push_this(ctx);
	duk_get_prop_string(ctx, -1, ILibDuktape_Console_INFO_Level);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Console_setInfoMask(duk_context *ctx)
{
	ILIBLOGMESSAGEX2_SetMask(duk_require_uint(ctx, 0));
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_canonical_get(duk_context *ctx)
{
#if defined(WIN32)
	DWORD mode = 0;
	GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode);
	duk_push_boolean(ctx, (mode & ENABLE_LINE_INPUT) == ENABLE_LINE_INPUT);
#elif defined(_POSIX)
	struct termios term;
	tcgetattr(fileno(stdin), &term);
	duk_push_boolean(ctx, (term.c_lflag & ICANON) == ICANON);
#else
	duk_push_boolean(ctx, 1);
#endif
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Console_canonical_set(duk_context *ctx)
{
	int val = duk_require_boolean(ctx, 0) ? 1 : 0;

#if defined(WIN32)
	DWORD mode = 0;
	GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode);
	if (val == 0)
	{
		mode = mode & 0xFFFFFFFD;
	}
	else
	{
		mode |= ENABLE_LINE_INPUT;
	}
	SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode);
#elif defined(_POSIX)
	struct termios term;
	tcgetattr(fileno(stdin), &term);

	if (val == 0)
	{
		term.c_lflag &= ~ICANON;
	}
	else
	{
		term.c_lflag |= ICANON;
	}
	tcsetattr(fileno(stdin), 0, &term);
#else
	duk_push_boolean(ctx, 1);
#endif
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_echo_get(duk_context *ctx)
{
#if defined(WIN32)
	DWORD mode = 0;
	GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode);
	duk_push_boolean(ctx, (mode & ENABLE_ECHO_INPUT) == ENABLE_ECHO_INPUT);
#elif defined(_POSIX)
	struct termios term;
	tcgetattr(fileno(stdin), &term);
	duk_push_boolean(ctx, (term.c_lflag & ECHO) == ECHO);
#else
	duk_push_boolean(ctx, 1);
#endif
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Console_echo_set(duk_context *ctx)
{
	int val = duk_require_boolean(ctx, 0) ? 1 : 0;

#if defined(WIN32)
	DWORD mode = 0;
	GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode);
	if (val == 0)
	{
		mode = mode & 0xFFFFFFFB;
	}
	else
	{
		mode |= ENABLE_ECHO_INPUT;
	}
	SetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), mode);
#elif defined(_POSIX)
	struct termios term;
	tcgetattr(fileno(stdin), &term);

	if (val == 0)
	{
		term.c_lflag &= ~ECHO;
	}
	else
	{
		term.c_lflag |= ECHO;
	}
	tcsetattr(fileno(stdin), 0, &term);
#endif
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_Console_rawLog(duk_context *ctx)
{
	char *val = (char*)duk_require_string(ctx, 0);
	ILIBLOGMESSAGEX("%s", val);
	return(0);
}
void ILibDuktape_Polyfills_Console(duk_context *ctx)
{
	// Polyfill console.log()
#ifdef WIN32
	SetConsoleOutputCP(CP_UTF8);
#endif

	if (duk_has_prop_string(ctx, -1, "console"))
	{
		duk_get_prop_string(ctx, -1, "console");									// [g][console]
	}
	else
	{
		duk_push_object(ctx);														// [g][console]
		duk_dup(ctx, -1);															// [g][console][console]
		duk_put_prop_string(ctx, -3, "console");									// [g][console]
	}

	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "logType", (int)ILibDuktape_LogType_Normal, "log", ILibDuktape_Polyfills_Console_log, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "logType", (int)ILibDuktape_LogType_Warn, "warn", ILibDuktape_Polyfills_Console_log, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "logType", (int)ILibDuktape_LogType_Error, "error", ILibDuktape_Polyfills_Console_log, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "logType", (int)ILibDuktape_LogType_Info1, "info1", ILibDuktape_Polyfills_Console_log, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "logType", (int)ILibDuktape_LogType_Info2, "info2", ILibDuktape_Polyfills_Console_log, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "logType", (int)ILibDuktape_LogType_Info3, "info3", ILibDuktape_Polyfills_Console_log, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "rawLog", ILibDuktape_Polyfills_Console_rawLog, 1);

	ILibDuktape_CreateInstanceMethod(ctx, "enableWebLog", ILibDuktape_Polyfills_Console_enableWebLog, 1);
	ILibDuktape_CreateEventWithGetterAndSetterEx(ctx, "displayStreamPipeMessages", ILibDuktape_Polyfills_Console_displayStreamPipe_getter, ILibDuktape_Polyfills_Console_displayStreamPipe_setter);
	ILibDuktape_CreateEventWithGetterAndSetterEx(ctx, "displayFinalizerMessages", ILibDuktape_Polyfills_Console_displayFinalizer_getter, ILibDuktape_Polyfills_Console_displayFinalizer_setter);
	ILibDuktape_CreateInstanceMethod(ctx, "logReferenceCount", ILibDuktape_Polyfills_Console_logRefCount, 1);
	
	ILibDuktape_CreateInstanceMethod(ctx, "setDestination", ILibDuktape_Polyfills_Console_setDestination, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "setInfoLevel", ILibDuktape_Polyfills_Console_setInfoLevel, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "getInfoLevel", ILibDuktape_Polyfills_Console_getInfoLevel, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "setInfoMask", ILibDuktape_Polyfills_Console_setInfoMask, 1);
	ILibDuktape_CreateEventWithGetterAndSetterEx(ctx, "echo", ILibDuktape_Polyfills_Console_echo_get, ILibDuktape_Polyfills_Console_echo_set);
	ILibDuktape_CreateEventWithGetterAndSetterEx(ctx, "canonical", ILibDuktape_Polyfills_Console_canonical_get, ILibDuktape_Polyfills_Console_canonical_set);

	duk_push_object(ctx);
	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_DISABLED); duk_put_prop_string(ctx, -2, "DISABLED");
	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_StdOut); duk_put_prop_string(ctx, -2, "STDOUT");
	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_ServerConsole); duk_put_prop_string(ctx, -2, "SERVERCONSOLE");
	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_WebLog); duk_put_prop_string(ctx, -2, "WEBLOG");
	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_LogFile); duk_put_prop_string(ctx, -2, "LOGFILE");
	ILibDuktape_CreateReadonlyProperty(ctx, "Destinations");

	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_StdOut | ILibDuktape_Console_DestinationFlags_LogFile);
	duk_put_prop_string(ctx, -2, ILibDuktape_Console_ERROR_Destination);

	duk_push_int(ctx, ILibDuktape_Console_DestinationFlags_StdOut | ILibDuktape_Console_DestinationFlags_LogFile);
	duk_put_prop_string(ctx, -2, ILibDuktape_Console_WARN_Destination);

	duk_push_int(ctx, 0); duk_put_prop_string(ctx, -2, ILibDuktape_Console_INFO_Level);

	duk_pop(ctx);																	// [g]
}
duk_ret_t ILibDuktape_ntohl(duk_context *ctx)
{
	duk_size_t bufferLen;
	char *buffer = Duktape_GetBuffer(ctx, 0, &bufferLen);
	int offset = duk_require_int(ctx, 1);

	if ((int)bufferLen < (4 + offset)) { return(ILibDuktape_Error(ctx, "buffer too small")); }
	duk_push_int(ctx, ntohl(ILibUnaligned_Read32(buffer + offset)));
	return 1;
}
duk_ret_t ILibDuktape_ntohs(duk_context *ctx)
{
	duk_size_t bufferLen;
	char *buffer = Duktape_GetBuffer(ctx, 0, &bufferLen);
	int offset = duk_require_int(ctx, 1);

	if ((int)bufferLen < 2 + offset) { return(ILibDuktape_Error(ctx, "buffer too small")); }
	duk_push_int(ctx, ntohs(ILibUnaligned_Read16(buffer + offset)));
	return 1;
}
duk_ret_t ILibDuktape_htonl(duk_context *ctx)
{
	duk_size_t bufferLen;
	char *buffer = Duktape_GetBuffer(ctx, 0, &bufferLen);
	int offset = duk_require_int(ctx, 1);
	unsigned int val = (unsigned int)duk_require_int(ctx, 2);

	if ((int)bufferLen < (4 + offset)) { return(ILibDuktape_Error(ctx, "buffer too small")); }
	ILibUnaligned_Write32(buffer + offset, htonl(val));
	return 0;
}
duk_ret_t ILibDuktape_htons(duk_context *ctx)
{
	duk_size_t bufferLen;
	char *buffer = Duktape_GetBuffer(ctx, 0, &bufferLen);
	int offset = duk_require_int(ctx, 1);
	unsigned int val = (unsigned int)duk_require_int(ctx, 2);

	if ((int)bufferLen < (2 + offset)) { return(ILibDuktape_Error(ctx, "buffer too small")); }
	ILibUnaligned_Write16(buffer + offset, htons((unsigned short)val));
	return 0;
}
void ILibDuktape_Polyfills_byte_ordering(duk_context *ctx)
{
	ILibDuktape_CreateInstanceMethod(ctx, "ntohl", ILibDuktape_ntohl, 2);
	ILibDuktape_CreateInstanceMethod(ctx, "ntohs", ILibDuktape_ntohs, 2);
	ILibDuktape_CreateInstanceMethod(ctx, "htonl", ILibDuktape_htonl, 3);
	ILibDuktape_CreateInstanceMethod(ctx, "htons", ILibDuktape_htons, 3);
}

typedef enum ILibDuktape_Timer_Type
{
	ILibDuktape_Timer_Type_TIMEOUT = 0,
	ILibDuktape_Timer_Type_INTERVAL = 1,
	ILibDuktape_Timer_Type_IMMEDIATE = 2
}ILibDuktape_Timer_Type;
typedef struct ILibDuktape_Timer
{
	duk_context *ctx;
	void *object;
	void *callback;
	void *args;
	int timeout;
	ILibDuktape_Timer_Type timerType;
}ILibDuktape_Timer;

duk_ret_t ILibDuktape_Polyfills_timer_finalizer(duk_context *ctx)
{
	// Make sure we remove any timers just in case, so we don't leak resources
	ILibDuktape_Timer *ptrs;
	if (duk_has_prop_string(ctx, 0, ILibDuktape_Timer_Ptrs))
	{
		duk_get_prop_string(ctx, 0, ILibDuktape_Timer_Ptrs);
		if (duk_has_prop_string(ctx, 0, "\xFF_callback"))
		{
			duk_del_prop_string(ctx, 0, "\xFF_callback");
		}
		if (duk_has_prop_string(ctx, 0, "\xFF_argArray"))
		{
			duk_del_prop_string(ctx, 0, "\xFF_argArray");
		}
		ptrs = (ILibDuktape_Timer*)Duktape_GetBuffer(ctx, -1, NULL);

		ILibLifeTime_Remove(ILibGetBaseTimer(Duktape_GetChain(ctx)), ptrs);
	}

	duk_eval_string(ctx, "require('events')");			// [events]
	duk_prepare_method_call(ctx, -1, "deleteProperty");	// [events][deleteProperty][this]
	duk_push_this(ctx);									// [events][deleteProperty][this][timer]
	duk_prepare_method_call(ctx, -4, "hiddenProperties");//[events][deleteProperty][this][timer][hidden][this]
	duk_push_this(ctx);									// [events][deleteProperty][this][timer][hidden][this][timer]
	duk_call_method(ctx, 1);							// [events][deleteProperty][this][timer][array]
	duk_call_method(ctx, 2);							// [events][ret]
	return 0;
}
void ILibDuktape_Polyfills_timer_elapsed(void *obj)
{
	ILibDuktape_Timer *ptrs = (ILibDuktape_Timer*)obj;
	int argCount, i;
	char *funcName;

	if (!ILibMemory_CanaryOK(ptrs)) { return; }
	
	duk_context *ctx = ptrs->ctx;
	if (duk_check_stack(ctx, 3) == 0) { return; }

	duk_push_heapptr(ctx, ptrs->callback);				// [func]
	funcName = Duktape_GetStringPropertyValue(ctx, -1, "name", "unknown_method");
	duk_push_heapptr(ctx, ptrs->object);				// [func][this]
	duk_push_heapptr(ctx, ptrs->args);					// [func][this][argArray]

	if (ptrs->timerType == ILibDuktape_Timer_Type_INTERVAL)
	{
		char *metadata = ILibLifeTime_GetCurrentTriggeredMetadata(ILibGetBaseTimer(duk_ctx_chain(ctx)));
		ILibLifeTime_AddEx3(ILibGetBaseTimer(Duktape_GetChain(ctx)), ptrs, ptrs->timeout, ILibDuktape_Polyfills_timer_elapsed, NULL, metadata);
	}
	else
	{
		// setTimeout/setImmediate: release reference now it has fired.
		duk_push_heap_stash(ctx);
		duk_del_prop_string(ctx, -1, Duktape_GetStashKey(ptrs->object));
		duk_pop(ctx);

		duk_del_prop_string(ctx, -2, "\xFF_callback");
		duk_del_prop_string(ctx, -2, "\xFF_argArray");
		duk_del_prop_string(ctx, -2, ILibDuktape_Timer_Ptrs);
	}

	argCount = (int)duk_get_length(ctx, -1);
	for (i = 0; i < argCount; ++i)
	{
		duk_get_prop_index(ctx, -1, i);					// [func][this][argArray][arg]
		duk_swap_top(ctx, -2);							// [func][this][arg][argArray]
	}
	duk_pop(ctx);										// [func][this][...arg...]
	if (duk_pcall_method(ctx, argCount) != 0) { ILibDuktape_Process_UncaughtExceptionEx(ctx, "timers.onElapsed() callback handler on '%s()' ", funcName); }
	duk_pop(ctx);										// ...
}
duk_ret_t ILibDuktape_Polyfills_Timer_Metadata(duk_context *ctx)
{
	duk_push_this(ctx);
	ILibLifeTime_Token token = (ILibLifeTime_Token)Duktape_GetPointerProperty(ctx, -1, "\xFF_token");
	if (token != NULL)
	{
		duk_size_t metadataLen;
		char *metadata = (char*)duk_require_lstring(ctx, 0, &metadataLen);
		ILibLifeTime_SetMetadata(token, metadata, metadataLen);
	}
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_timer_set(duk_context *ctx)
{
	char *metadata = NULL;
	int nargs = duk_get_top(ctx);
	ILibDuktape_Timer *ptrs;
	ILibDuktape_Timer_Type timerType;
	void *chain = Duktape_GetChain(ctx);
	int argx;

	duk_push_current_function(ctx);
	duk_get_prop_string(ctx, -1, "type");
	timerType = (ILibDuktape_Timer_Type)duk_get_int(ctx, -1);

	duk_push_object(ctx);																	//[retVal]
	switch (timerType)
	{
	case ILibDuktape_Timer_Type_IMMEDIATE:
		ILibDuktape_WriteID(ctx, "Timers.immediate");	
		metadata = "setImmediate()";
		break;
	case ILibDuktape_Timer_Type_INTERVAL:
		ILibDuktape_WriteID(ctx, "Timers.interval");
		metadata = "setInterval()";
		break;
	case ILibDuktape_Timer_Type_TIMEOUT:
		ILibDuktape_WriteID(ctx, "Timers.timeout");
		metadata = "setTimeout()";
		break;
	}

	// save all timer references so they can't be GC'd while running
	duk_push_heap_stash(ctx);															//[retVal][stash]
	duk_dup(ctx, -2);																	//[retVal][stash][timer]
	duk_put_prop_string(ctx, -2, Duktape_GetStashKey(duk_get_heapptr(ctx, -1)));		//[retVal][stash]
	duk_pop(ctx);																		//[retVal]

	ILibDuktape_CreateFinalizer(ctx, ILibDuktape_Polyfills_timer_finalizer);
	
	ptrs = (ILibDuktape_Timer*)Duktape_PushBuffer(ctx, sizeof(ILibDuktape_Timer));	//[retVal][ptrs]
	duk_put_prop_string(ctx, -2, ILibDuktape_Timer_Ptrs);							//[retVal]

	ptrs->ctx = ctx;
	ptrs->object = duk_get_heapptr(ctx, -1);
	ptrs->timerType = timerType;
	ptrs->timeout = timerType == ILibDuktape_Timer_Type_IMMEDIATE ? 0 : (int)duk_require_int(ctx, 1);
	ptrs->callback = duk_require_heapptr(ctx, 0);

	duk_push_array(ctx);																			//[retVal][argArray]
	for (argx = ILibDuktape_Timer_Type_IMMEDIATE == timerType ? 1 : 2; argx < nargs; ++argx)
	{
		duk_dup(ctx, argx);																			//[retVal][argArray][arg]
		duk_put_prop_index(ctx, -2, argx - (ILibDuktape_Timer_Type_IMMEDIATE == timerType ? 1 : 2));//[retVal][argArray]
	}
	ptrs->args = duk_get_heapptr(ctx, -1);															//[retVal]
	duk_put_prop_string(ctx, -2, "\xFF_argArray");

	duk_dup(ctx, 0);																				//[retVal][callback]
	duk_put_prop_string(ctx, -2, "\xFF_callback");													//[retVal]

	duk_push_pointer(
		ctx,
		ILibLifeTime_AddEx3(ILibGetBaseTimer(chain), ptrs, ptrs->timeout, ILibDuktape_Polyfills_timer_elapsed, NULL, metadata));
	duk_put_prop_string(ctx, -2, "\xFF_token");
	ILibDuktape_CreateEventWithSetterEx(ctx, "metadata", ILibDuktape_Polyfills_Timer_Metadata);
	return 1;
}
duk_ret_t ILibDuktape_Polyfills_timer_clear(duk_context *ctx)
{
	ILibDuktape_Timer *ptrs;
	ILibDuktape_Timer_Type timerType;
	
	duk_push_current_function(ctx);
	duk_get_prop_string(ctx, -1, "type");
	timerType = (ILibDuktape_Timer_Type)duk_get_int(ctx, -1);

	if(!duk_has_prop_string(ctx, 0, ILibDuktape_Timer_Ptrs)) 
	{
		switch (timerType)
		{
			case ILibDuktape_Timer_Type_TIMEOUT:
				return(ILibDuktape_Error(ctx, "timers.clearTimeout(): Invalid Parameter"));
			case ILibDuktape_Timer_Type_INTERVAL:
				return(ILibDuktape_Error(ctx, "timers.clearInterval(): Invalid Parameter"));
			case ILibDuktape_Timer_Type_IMMEDIATE:
				return(ILibDuktape_Error(ctx, "timers.clearImmediate(): Invalid Parameter"));
		}
	}

	duk_dup(ctx, 0);
	duk_del_prop_string(ctx, -1, "\xFF_argArray");

	duk_get_prop_string(ctx, 0, ILibDuktape_Timer_Ptrs);
	ptrs = (ILibDuktape_Timer*)Duktape_GetBuffer(ctx, -1, NULL);

	// release timer reference so it can be GC'd
	duk_push_heap_stash(ctx);
	duk_del_prop_string(ctx, -1, Duktape_GetStashKey(ptrs->object));
	duk_pop(ctx);

	ILibLifeTime_Remove(ILibGetBaseTimer(Duktape_GetChain(ctx)), ptrs);
	return 0;
}
void ILibDuktape_Polyfills_timer(duk_context *ctx)
{
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "type", ILibDuktape_Timer_Type_TIMEOUT, "setTimeout", ILibDuktape_Polyfills_timer_set, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "type", ILibDuktape_Timer_Type_INTERVAL, "setInterval", ILibDuktape_Polyfills_timer_set, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "type", ILibDuktape_Timer_Type_IMMEDIATE, "setImmediate", ILibDuktape_Polyfills_timer_set, DUK_VARARGS);

	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "type", ILibDuktape_Timer_Type_TIMEOUT, "clearTimeout", ILibDuktape_Polyfills_timer_clear, 1);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "type", ILibDuktape_Timer_Type_INTERVAL, "clearInterval", ILibDuktape_Polyfills_timer_clear, 1);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "type", ILibDuktape_Timer_Type_IMMEDIATE, "clearImmediate", ILibDuktape_Polyfills_timer_clear, 1);
}
duk_ret_t ILibDuktape_Polyfills_getJSModule(duk_context *ctx)
{
	if (ILibDuktape_ModSearch_GetJSModule(ctx, (char*)duk_require_string(ctx, 0)) == 0)
	{
		return(ILibDuktape_Error(ctx, "getJSModule(): (%s) not found", (char*)duk_require_string(ctx, 0)));
	}
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_getJSModuleDate(duk_context *ctx)
{
	duk_push_uint(ctx, ILibDuktape_ModSearch_GetJSModuleDate(ctx, (char*)duk_require_string(ctx, 0)));
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_addModule(duk_context *ctx)
{
	int narg = duk_get_top(ctx);
	duk_size_t moduleLen;
	duk_size_t moduleNameLen;
	char *module = (char*)Duktape_GetBuffer(ctx, 1, &moduleLen);
	char *moduleName = (char*)Duktape_GetBuffer(ctx, 0, &moduleNameLen);
	char *mtime = narg > 2 ? (char*)duk_require_string(ctx, 2) : NULL;
	int add = 0;

	ILibDuktape_Polyfills_getJSModuleDate(ctx);								// [existing]
	uint32_t update = 0;
	uint32_t existing = duk_get_uint(ctx, -1);
	duk_pop(ctx);															// ...

	if (mtime != NULL)
	{
		// Check the timestamps
		duk_push_sprintf(ctx, "(new Date('%s')).getTime()/1000", mtime);	// [str]
		duk_eval(ctx);														// [new]
		update = duk_get_uint(ctx, -1);
		duk_pop(ctx);														// ...
	}
	if ((update > existing) || (update == existing && update == 0)) { add = 1; }

	if (add != 0)
	{
		if (ILibDuktape_ModSearch_IsRequired(ctx, moduleName, (int)moduleNameLen) != 0)
		{
			// Module is already cached, so we need to do some magic
			duk_push_sprintf(ctx, "if(global._legacyrequire==null) {global._legacyrequire = global.require; global.require = global._altrequire;}");
			duk_eval_noresult(ctx);
		}
		if (ILibDuktape_ModSearch_AddModuleEx(ctx, moduleName, module, (int)moduleLen, mtime) != 0)
		{
			return(ILibDuktape_Error(ctx, "Cannot add module: %s", moduleName));
		}
	}
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_addCompressedModule_dataSink(duk_context *ctx)
{
	duk_push_this(ctx);								// [stream]
	if (!duk_has_prop_string(ctx, -1, "_buffer"))
	{
		duk_push_array(ctx);						// [stream][array]
		duk_dup(ctx, 0);							// [stream][array][buffer]
		duk_array_push(ctx, -2);					// [stream][array]
		duk_buffer_concat(ctx);						// [stream][buffer]
		duk_put_prop_string(ctx, -2, "_buffer");	// [stream]
	}
	else
	{
		duk_push_array(ctx);						// [stream][array]
		duk_get_prop_string(ctx, -2, "_buffer");	// [stream][array][buffer]
		duk_array_push(ctx, -2);					// [stream][array]
		duk_dup(ctx, 0);							// [stream][array][buffer]
		duk_array_push(ctx, -2);					// [stream][array]
		duk_buffer_concat(ctx);						// [stream][buffer]
		duk_put_prop_string(ctx, -2, "_buffer");	// [stream]
	}
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_addCompressedModule(duk_context *ctx)
{
	int narg = duk_get_top(ctx);
	duk_eval_string(ctx, "require('compressed-stream').createDecompressor();");
	duk_dup(ctx, 0); duk_put_prop_string(ctx, -2, ILibDuktape_EventEmitter_FinalizerDebugMessage);
	void *decoder = duk_get_heapptr(ctx, -1);
	ILibDuktape_EventEmitter_AddOnEx(ctx, -1, "data", ILibDuktape_Polyfills_addCompressedModule_dataSink);

	duk_dup(ctx, -1);						// [stream]
	duk_get_prop_string(ctx, -1, "end");	// [stream][end]
	duk_swap_top(ctx, -2);					// [end][this]
	duk_dup(ctx, 1);						// [end][this][buffer]
	if (duk_pcall_method(ctx, 1) == 0)
	{
		duk_push_heapptr(ctx, decoder);				// [stream]
		duk_get_prop_string(ctx, -1, "_buffer");	// [stream][buffer]
		duk_get_prop_string(ctx, -1, "toString");	// [stream][buffer][toString]
		duk_swap_top(ctx, -2);						// [stream][toString][this]
		duk_call_method(ctx, 0);					// [stream][decodedString]
		duk_push_global_object(ctx);				// [stream][decodedString][global]
		duk_get_prop_string(ctx, -1, "addModule");	// [stream][decodedString][global][addModule]
		duk_swap_top(ctx, -2);						// [stream][decodedString][addModule][this]
		duk_dup(ctx, 0);							// [stream][decodedString][addModule][this][name]
		duk_dup(ctx, -4);							// [stream][decodedString][addModule][this][name][string]
		if (narg > 2) { duk_dup(ctx, 2); }
		duk_pcall_method(ctx, narg);
	}

	duk_push_heapptr(ctx, decoder);							// [stream]
	duk_prepare_method_call(ctx, -1, "removeAllListeners");	// [stream][remove][this]
	duk_pcall_method(ctx, 0);

	return(0);
}
duk_ret_t ILibDuktape_Polyfills_addModuleObject(duk_context *ctx)
{
	void *module = duk_require_heapptr(ctx, 1);
	char *moduleName = (char*)duk_require_string(ctx, 0);

	ILibDuktape_ModSearch_AddModuleObject(ctx, moduleName, module);
	return(0);
}
duk_ret_t ILibDuktape_Queue_Finalizer(duk_context *ctx)
{
	duk_get_prop_string(ctx, 0, ILibDuktape_Queue_Ptr);
	ILibQueue_Destroy((ILibQueue)duk_get_pointer(ctx, -1));
	return(0);
}
duk_ret_t ILibDuktape_Queue_EnQueue(duk_context *ctx)
{
	ILibQueue Q;
	int i;
	int nargs = duk_get_top(ctx);
	duk_push_this(ctx);																// [queue]
	duk_get_prop_string(ctx, -1, ILibDuktape_Queue_Ptr);							// [queue][ptr]
	Q = (ILibQueue)duk_get_pointer(ctx, -1);
	duk_pop(ctx);																	// [queue]

	ILibDuktape_Push_ObjectStash(ctx);												// [queue][stash]
	duk_push_array(ctx);															// [queue][stash][array]
	for (i = 0; i < nargs; ++i)
	{
		duk_dup(ctx, i);															// [queue][stash][array][arg]
		duk_put_prop_index(ctx, -2, i);												// [queue][stash][array]
	}
	ILibQueue_EnQueue(Q, duk_get_heapptr(ctx, -1));
	duk_put_prop_string(ctx, -2, Duktape_GetStashKey(duk_get_heapptr(ctx, -1)));	// [queue][stash]
	return(0);
}
duk_ret_t ILibDuktape_Queue_DeQueue(duk_context *ctx)
{
	duk_push_current_function(ctx);
	duk_get_prop_string(ctx, -1, "peek");
	int peek = duk_get_int(ctx, -1);

	duk_push_this(ctx);										// [Q]
	duk_get_prop_string(ctx, -1, ILibDuktape_Queue_Ptr);	// [Q][ptr]
	ILibQueue Q = (ILibQueue)duk_get_pointer(ctx, -1);
	void *h = peek == 0 ? ILibQueue_DeQueue(Q) : ILibQueue_PeekQueue(Q);
	if (h == NULL) { return(ILibDuktape_Error(ctx, "Queue is empty")); }
	duk_pop(ctx);											// [Q]
	ILibDuktape_Push_ObjectStash(ctx);						// [Q][stash]
	duk_push_heapptr(ctx, h);								// [Q][stash][array]
	int length = (int)duk_get_length(ctx, -1);
	int i;
	for (i = 0; i < length; ++i)
	{
		duk_get_prop_index(ctx, -i - 1, i);				   // [Q][stash][array][args]
	}
	if (peek == 0) { duk_del_prop_string(ctx, -length - 2, Duktape_GetStashKey(h)); }
	return(length);
}
duk_ret_t ILibDuktape_Queue_isEmpty(duk_context *ctx)
{
	duk_push_this(ctx);
	duk_push_boolean(ctx, ILibQueue_IsEmpty((ILibQueue)Duktape_GetPointerProperty(ctx, -1, ILibDuktape_Queue_Ptr)));
	return(1);
}
duk_ret_t ILibDuktape_Queue_new(duk_context *ctx)
{
	duk_push_object(ctx);									// [queue]
	duk_push_pointer(ctx, ILibQueue_Create());				// [queue][ptr]
	duk_put_prop_string(ctx, -2, ILibDuktape_Queue_Ptr);	// [queue]

	ILibDuktape_CreateFinalizer(ctx, ILibDuktape_Queue_Finalizer);
	ILibDuktape_CreateInstanceMethod(ctx, "enQueue", ILibDuktape_Queue_EnQueue, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "peek", 0, "deQueue", ILibDuktape_Queue_DeQueue, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethodWithIntProperty(ctx, "peek", 1, "peekQueue", ILibDuktape_Queue_DeQueue, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "isEmpty", ILibDuktape_Queue_isEmpty, 0);

	return(1);
}
void ILibDuktape_Queue_Push(duk_context *ctx, void* chain)
{
	duk_push_c_function(ctx, ILibDuktape_Queue_new, 0);
}

typedef struct ILibDuktape_DynamicBuffer_data
{
	int start;
	int end;
	int unshiftBytes;
	char *buffer;
	int bufferLen;
}ILibDuktape_DynamicBuffer_data;

typedef struct ILibDuktape_DynamicBuffer_ContextSwitchData
{
	void *chain;
	void *heapptr;
	ILibDuktape_DuplexStream *stream;
	ILibDuktape_DynamicBuffer_data *data;
	int bufferLen;
	char buffer[];
}ILibDuktape_DynamicBuffer_ContextSwitchData;

ILibTransport_DoneState ILibDuktape_DynamicBuffer_WriteSink(ILibDuktape_DuplexStream *stream, char *buffer, int bufferLen, void *user);
void ILibDuktape_DynamicBuffer_WriteSink_ChainThread(void *chain, void *user)
{
	ILibDuktape_DynamicBuffer_ContextSwitchData *data = (ILibDuktape_DynamicBuffer_ContextSwitchData*)user;
	if(ILibMemory_CanaryOK(data->stream))
	{
		ILibDuktape_DynamicBuffer_WriteSink(data->stream, data->buffer, data->bufferLen, data->data);
		ILibDuktape_DuplexStream_Ready(data->stream);
	}
	free(user);
}
ILibTransport_DoneState ILibDuktape_DynamicBuffer_WriteSink(ILibDuktape_DuplexStream *stream, char *buffer, int bufferLen, void *user)
{
	ILibDuktape_DynamicBuffer_data *data = (ILibDuktape_DynamicBuffer_data*)user;
	if (ILibIsRunningOnChainThread(stream->readableStream->chain) == 0)
	{
		ILibDuktape_DynamicBuffer_ContextSwitchData *tmp = (ILibDuktape_DynamicBuffer_ContextSwitchData*)ILibMemory_Allocate(sizeof(ILibDuktape_DynamicBuffer_ContextSwitchData) + bufferLen, 0, NULL, NULL);
		tmp->chain = stream->readableStream->chain;
		tmp->heapptr = stream->ParentObject;
		tmp->stream = stream;
		tmp->data = data;
		tmp->bufferLen = bufferLen;
		memcpy_s(tmp->buffer, bufferLen, buffer, bufferLen);
		Duktape_RunOnEventLoop(tmp->chain, duk_ctx_nonce(stream->readableStream->ctx), stream->readableStream->ctx, ILibDuktape_DynamicBuffer_WriteSink_ChainThread, NULL, tmp);
		return(ILibTransport_DoneState_INCOMPLETE);
	}


	if ((data->bufferLen - data->start - data->end) < bufferLen)
	{
		if (data->end > 0)
		{
			// Move the buffer first
			memmove_s(data->buffer, data->bufferLen, data->buffer + data->start, data->end);
			data->start = 0;
		}
		if ((data->bufferLen - data->end) < bufferLen)
		{
			// Need to resize buffer first
			int tmpSize = data->bufferLen;
			while ((tmpSize - data->end) < bufferLen)
			{
				tmpSize += 4096;
			}
			if ((data->buffer = (char*)realloc(data->buffer, tmpSize)) == NULL) { ILIBCRITICALEXIT(254); }
			data->bufferLen = tmpSize;
		}
	}


	memcpy_s(data->buffer + data->start + data->end, data->bufferLen - data->start - data->end, buffer, bufferLen);
	data->end += bufferLen;

	int unshifted = 0;
	do
	{
		duk_push_heapptr(stream->readableStream->ctx, stream->ParentObject);		// [ds]
		duk_get_prop_string(stream->readableStream->ctx, -1, "emit");				// [ds][emit]
		duk_swap_top(stream->readableStream->ctx, -2);								// [emit][this]
		duk_push_string(stream->readableStream->ctx, "readable");					// [emit][this][readable]
		if (duk_pcall_method(stream->readableStream->ctx, 1) != 0) { ILibDuktape_Process_UncaughtExceptionEx(stream->readableStream->ctx, "DynamicBuffer.WriteSink => readable(): "); }
		duk_pop(stream->readableStream->ctx);										// ...

		ILibDuktape_DuplexStream_WriteData(stream, data->buffer + data->start, data->end);
		if (data->unshiftBytes == 0)
		{
			// All the data was consumed
			data->start = data->end = 0;
		}
		else
		{
			unshifted = (data->end - data->unshiftBytes);
			if (unshifted > 0)
			{
				data->start += unshifted;
				data->end = data->unshiftBytes;
				data->unshiftBytes = 0;
			}
		}
	} while (unshifted != 0);

	return(ILibTransport_DoneState_COMPLETE);
}
void ILibDuktape_DynamicBuffer_EndSink(ILibDuktape_DuplexStream *stream, void *user)
{
	ILibDuktape_DuplexStream_WriteEnd(stream);
}
duk_ret_t ILibDuktape_DynamicBuffer_Finalizer(duk_context *ctx)
{
	duk_get_prop_string(ctx, 0, "\xFF_buffer");
	ILibDuktape_DynamicBuffer_data *data = (ILibDuktape_DynamicBuffer_data*)Duktape_GetBuffer(ctx, -1, NULL);
	free(data->buffer);
	return(0);
}

int ILibDuktape_DynamicBuffer_unshift(ILibDuktape_DuplexStream *sender, int unshiftBytes, void *user)
{
	ILibDuktape_DynamicBuffer_data *data = (ILibDuktape_DynamicBuffer_data*)user;
	data->unshiftBytes = unshiftBytes;
	return(unshiftBytes);
}
duk_ret_t ILibDuktape_DynamicBuffer_read(duk_context *ctx)
{
	ILibDuktape_DynamicBuffer_data *data;
	duk_push_this(ctx);															// [DynamicBuffer]
	duk_get_prop_string(ctx, -1, "\xFF_buffer");								// [DynamicBuffer][buffer]
	data = (ILibDuktape_DynamicBuffer_data*)Duktape_GetBuffer(ctx, -1, NULL);
	int len = data->bufferLen - (data->start + data->end);
	memcpy_s(duk_push_fixed_buffer(ctx, len), len, data->buffer + data->start, len);	// [DynamicBuffer][buffer][fixedBuffer]
	duk_push_buffer_object(ctx, -1, 0, len, DUK_BUFOBJ_NODEJS_BUFFER);
	return(1);
}
duk_ret_t ILibDuktape_DynamicBuffer_new(duk_context *ctx)
{
	ILibDuktape_DynamicBuffer_data *data;
	int initSize = 4096;
	if (duk_get_top(ctx) != 0)
	{
		initSize = duk_require_int(ctx, 0);
	}

	duk_push_object(ctx);					// [stream]
	duk_push_fixed_buffer(ctx, sizeof(ILibDuktape_DynamicBuffer_data));
	data = (ILibDuktape_DynamicBuffer_data*)Duktape_GetBuffer(ctx, -1, NULL);
	memset(data, 0, sizeof(ILibDuktape_DynamicBuffer_data));
	duk_put_prop_string(ctx, -2, "\xFF_buffer");

	data->bufferLen = initSize;
	data->buffer = (char*)malloc(initSize);

	ILibDuktape_DuplexStream_InitEx(ctx, ILibDuktape_DynamicBuffer_WriteSink, ILibDuktape_DynamicBuffer_EndSink, NULL, NULL, ILibDuktape_DynamicBuffer_unshift, data);
	ILibDuktape_EventEmitter_CreateEventEx(ILibDuktape_EventEmitter_GetEmitter(ctx, -1), "readable");
	ILibDuktape_CreateInstanceMethod(ctx, "read", ILibDuktape_DynamicBuffer_read, DUK_VARARGS);
	ILibDuktape_CreateFinalizer(ctx, ILibDuktape_DynamicBuffer_Finalizer);

	return(1);
}

void ILibDuktape_DynamicBuffer_Push(duk_context *ctx, void *chain)
{
	duk_push_c_function(ctx, ILibDuktape_DynamicBuffer_new, DUK_VARARGS);
}

duk_ret_t ILibDuktape_Polyfills_debugCrash(duk_context *ctx)
{
	void *p = NULL;
	((int*)p)[0] = 55;
	return(0);
}


void ILibDuktape_Stream_PauseSink(struct ILibDuktape_readableStream *sender, void *user)
{
}
void ILibDuktape_Stream_ResumeSink(struct ILibDuktape_readableStream *sender, void *user)
{
	int skip = 0;
	duk_size_t bufferLen;

	duk_push_heapptr(sender->ctx, sender->object);			// [stream]
	void *func = Duktape_GetHeapptrProperty(sender->ctx, -1, "_read");
	duk_pop(sender->ctx);									// ...

	while (func != NULL && sender->paused == 0)
	{
		duk_push_heapptr(sender->ctx, sender->object);									// [this]
		if (!skip && duk_has_prop_string(sender->ctx, -1, ILibDuktape_Stream_Buffer))
		{
			duk_get_prop_string(sender->ctx, -1, ILibDuktape_Stream_Buffer);			// [this][buffer]
			if ((bufferLen = duk_get_length(sender->ctx, -1)) > 0)
			{
				// Buffer is not empty, so we need to 'PUSH' it
				duk_get_prop_string(sender->ctx, -2, "push");							// [this][buffer][push]
				duk_dup(sender->ctx, -3);												// [this][buffer][push][this]
				duk_dup(sender->ctx, -3);												// [this][buffer][push][this][buffer]
				duk_remove(sender->ctx, -4);											// [this][push][this][buffer]
				duk_call_method(sender->ctx, 1);										// [this][boolean]
				sender->paused = !duk_get_boolean(sender->ctx, -1);
				duk_pop(sender->ctx);													// [this]

				if (duk_has_prop_string(sender->ctx, -1, ILibDuktape_Stream_Buffer))
				{
					duk_get_prop_string(sender->ctx, -1, ILibDuktape_Stream_Buffer);	// [this][buffer]
					if (duk_get_length(sender->ctx, -1) == bufferLen)
					{
						// All the data was unshifted
						skip = !sender->paused;					
					}
					duk_pop(sender->ctx);												// [this]
				}
				duk_pop(sender->ctx);													// ...
			}
			else
			{
				// Buffer is empty
				duk_pop(sender->ctx);													// [this]
				duk_del_prop_string(sender->ctx, -1, ILibDuktape_Stream_Buffer);
				duk_pop(sender->ctx);													// ...
			}
		}
		else
		{
			// We need to 'read' more data
			duk_push_heapptr(sender->ctx, func);										// [this][read]
			duk_swap_top(sender->ctx, -2);												// [read][this]
			if (duk_pcall_method(sender->ctx, 0) != 0) { ILibDuktape_Process_UncaughtException(sender->ctx); duk_pop(sender->ctx); break; }
			//																			// [buffer]
			if (duk_is_null_or_undefined(sender->ctx, -1))
			{
				duk_pop(sender->ctx);
				break;
			}
			duk_push_heapptr(sender->ctx, sender->object);								// [buffer][this]
			duk_swap_top(sender->ctx, -2);												// [this][buffer]
			if (duk_has_prop_string(sender->ctx, -2, ILibDuktape_Stream_Buffer))
			{
				duk_push_global_object(sender->ctx);									// [this][buffer][g]
				duk_get_prop_string(sender->ctx, -1, "Buffer");							// [this][buffer][g][Buffer]
				duk_remove(sender->ctx, -2);											// [this][buffer][Buffer]
				duk_get_prop_string(sender->ctx, -1, "concat");							// [this][buffer][Buffer][concat]
				duk_swap_top(sender->ctx, -2);											// [this][buffer][concat][this]
				duk_push_array(sender->ctx);											// [this][buffer][concat][this][Array]
				duk_get_prop_string(sender->ctx, -1, "push");							// [this][buffer][concat][this][Array][push]
				duk_dup(sender->ctx, -2);												// [this][buffer][concat][this][Array][push][this]
				duk_get_prop_string(sender->ctx, -7, ILibDuktape_Stream_Buffer);		// [this][buffer][concat][this][Array][push][this][buffer]
				duk_call_method(sender->ctx, 1); duk_pop(sender->ctx);					// [this][buffer][concat][this][Array]
				duk_get_prop_string(sender->ctx, -1, "push");							// [this][buffer][concat][this][Array][push]
				duk_dup(sender->ctx, -2);												// [this][buffer][concat][this][Array][push][this]
				duk_dup(sender->ctx, -6);												// [this][buffer][concat][this][Array][push][this][buffer]
				duk_remove(sender->ctx, -7);											// [this][concat][this][Array][push][this][buffer]
				duk_call_method(sender->ctx, 1); duk_pop(sender->ctx);					// [this][concat][this][Array]
				duk_call_method(sender->ctx, 1);										// [this][buffer]
			}
			duk_put_prop_string(sender->ctx, -2, ILibDuktape_Stream_Buffer);			// [this]
			duk_pop(sender->ctx);														// ...
			skip = 0;
		}
	}
}
int ILibDuktape_Stream_UnshiftSink(struct ILibDuktape_readableStream *sender, int unshiftBytes, void *user)
{
	duk_push_fixed_buffer(sender->ctx, unshiftBytes);									// [buffer]
	memcpy_s(Duktape_GetBuffer(sender->ctx, -1, NULL), unshiftBytes, sender->unshiftReserved, unshiftBytes);
	duk_push_heapptr(sender->ctx, sender->object);										// [buffer][stream]
	duk_push_buffer_object(sender->ctx, -2, 0, unshiftBytes, DUK_BUFOBJ_NODEJS_BUFFER);	// [buffer][stream][buffer]
	duk_put_prop_string(sender->ctx, -2, ILibDuktape_Stream_Buffer);					// [buffer][stream]
	duk_pop_2(sender->ctx);																// ...

	return(unshiftBytes);
}
duk_ret_t ILibDuktape_Stream_Push(duk_context *ctx)
{
	duk_push_this(ctx);																					// [stream]

	ILibDuktape_readableStream *RS = (ILibDuktape_readableStream*)Duktape_GetPointerProperty(ctx, -1, ILibDuktape_Stream_ReadablePtr);

	duk_size_t bufferLen;
	char *buffer = (char*)Duktape_GetBuffer(ctx, 0, &bufferLen);
	if (buffer != NULL)
	{
		duk_push_boolean(ctx, !ILibDuktape_readableStream_WriteDataEx(RS, 0, buffer, (int)bufferLen));		// [stream][buffer][retVal]
	}
	else
	{
		ILibDuktape_readableStream_WriteEnd(RS);
		duk_push_false(ctx);
	}
	return(1);
}
duk_ret_t ILibDuktape_Stream_EndSink(duk_context *ctx)
{
	duk_push_this(ctx);												// [stream]
	ILibDuktape_readableStream *RS = (ILibDuktape_readableStream*)Duktape_GetPointerProperty(ctx, -1, ILibDuktape_Stream_ReadablePtr);
	ILibDuktape_readableStream_WriteEnd(RS);
	return(0);
}
duk_ret_t ILibDuktape_Stream_readonlyError(duk_context *ctx)
{
	duk_push_current_function(ctx);
	duk_size_t len;
	char *propName = Duktape_GetStringPropertyValueEx(ctx, -1, "propName", "<unknown>", &len);
	duk_push_lstring(ctx, propName, len);
	duk_get_prop_string(ctx, -1, "concat");					// [string][concat]
	duk_swap_top(ctx, -2);									// [concat][this]
	duk_push_string(ctx, " is readonly");					// [concat][this][str]
	duk_call_method(ctx, 1);								// [str]
	duk_throw(ctx);
	return(0);
}
duk_idx_t ILibDuktape_Stream_newReadable(duk_context *ctx)
{
	ILibDuktape_readableStream *RS;
	duk_push_object(ctx);							// [Readable]
	ILibDuktape_WriteID(ctx, "stream.readable");
	RS = ILibDuktape_ReadableStream_InitEx(ctx, ILibDuktape_Stream_PauseSink, ILibDuktape_Stream_ResumeSink, ILibDuktape_Stream_UnshiftSink, NULL);
	RS->paused = 1;

	duk_push_pointer(ctx, RS);
	duk_put_prop_string(ctx, -2, ILibDuktape_Stream_ReadablePtr);
	ILibDuktape_CreateInstanceMethod(ctx, "push", ILibDuktape_Stream_Push, DUK_VARARGS);
	ILibDuktape_EventEmitter_AddOnceEx3(ctx, -1, "end", ILibDuktape_Stream_EndSink);

	if (duk_is_object(ctx, 0))
	{
		void *h = Duktape_GetHeapptrProperty(ctx, 0, "read");
		if (h != NULL) { duk_push_heapptr(ctx, h); duk_put_prop_string(ctx, -2, "_read"); }
		else
		{
			ILibDuktape_CreateEventWithSetterEx(ctx, "_read", ILibDuktape_Stream_readonlyError);
		}
	}
	return(1);
}
duk_ret_t ILibDuktape_Stream_Writable_WriteSink_Flush(duk_context *ctx)
{
	duk_push_current_function(ctx);
	ILibTransport_DoneState *retVal = (ILibTransport_DoneState*)Duktape_GetPointerProperty(ctx, -1, "retval");
	if (retVal != NULL)
	{
		*retVal = ILibTransport_DoneState_COMPLETE;
	}
	else
	{
		ILibDuktape_WritableStream *WS = (ILibDuktape_WritableStream*)Duktape_GetPointerProperty(ctx, -1, ILibDuktape_Stream_WritablePtr);
		ILibDuktape_WritableStream_Ready(WS);
	}
	return(0);
}
ILibTransport_DoneState ILibDuktape_Stream_Writable_WriteSink(struct ILibDuktape_WritableStream *stream, char *buffer, int bufferLen, void *user)
{
	void *h;
	ILibTransport_DoneState retVal = ILibTransport_DoneState_INCOMPLETE;
	duk_push_this(stream->ctx);																		// [writable]
	int bufmode = Duktape_GetIntPropertyValue(stream->ctx, -1, "bufferMode", 0);
	duk_get_prop_string(stream->ctx, -1, "_write");													// [writable][_write]
	duk_swap_top(stream->ctx, -2);																	// [_write][this]
	if(duk_stream_flags_isBuffer(stream->Reserved))
	{
		if (bufmode == 0)
		{
			// Legacy Mode. We use an external buffer, so a memcpy does not occur. JS must copy memory if it needs to save it
			duk_push_external_buffer(stream->ctx);													// [_write][this][extBuffer]
			duk_config_buffer(stream->ctx, -1, buffer, (duk_size_t)bufferLen);
		}
		else
		{
			// Compliant Mode. We copy the buffer into a buffer that will be wholly owned by the recipient
			char *cb = (char*)duk_push_fixed_buffer(stream->ctx, (duk_size_t)bufferLen);			// [_write][this][extBuffer]
			memcpy_s(cb, (size_t)bufferLen, buffer, (size_t)bufferLen);
		}
		duk_push_buffer_object(stream->ctx, -1, 0, (duk_size_t)bufferLen, DUK_BUFOBJ_NODEJS_BUFFER);// [_write][this][extBuffer][buffer]
		duk_remove(stream->ctx, -2);																// [_write][this][buffer]	
	}
	else
	{
		duk_push_lstring(stream->ctx, buffer, (duk_size_t)bufferLen);								// [_write][this][string]
	}
	duk_push_c_function(stream->ctx, ILibDuktape_Stream_Writable_WriteSink_Flush, DUK_VARARGS);		// [_write][this][string/buffer][callback]
	h = duk_get_heapptr(stream->ctx, -1);
	duk_push_heap_stash(stream->ctx);																// [_write][this][string/buffer][callback][stash]
	duk_dup(stream->ctx, -2);																		// [_write][this][string/buffer][callback][stash][callback]
	duk_put_prop_string(stream->ctx, -2, Duktape_GetStashKey(h));									// [_write][this][string/buffer][callback][stash]
	duk_pop(stream->ctx);																			// [_write][this][string/buffer][callback]
	duk_push_pointer(stream->ctx, stream); duk_put_prop_string(stream->ctx, -2, ILibDuktape_Stream_WritablePtr);

	duk_push_pointer(stream->ctx, &retVal);															// [_write][this][string/buffer][callback][retval]
	duk_put_prop_string(stream->ctx, -2, "retval");													// [_write][this][string/buffer][callback]
	if (duk_pcall_method(stream->ctx, 2) != 0)
	{
		ILibDuktape_Process_UncaughtExceptionEx(stream->ctx, "stream.writable.write(): "); retVal = ILibTransport_DoneState_ERROR;
	}
	else
	{
		if (retVal != ILibTransport_DoneState_COMPLETE)
		{
			retVal = duk_to_boolean(stream->ctx, -1) ? ILibTransport_DoneState_COMPLETE : ILibTransport_DoneState_INCOMPLETE;
		}
	}
	duk_pop(stream->ctx);																			// ...

	duk_push_heapptr(stream->ctx, h);																// [callback]
	duk_del_prop_string(stream->ctx, -1, "retval");
	duk_pop(stream->ctx);																			// ...
	
	duk_push_heap_stash(stream->ctx);
	duk_del_prop_string(stream->ctx, -1, Duktape_GetStashKey(h));
	duk_pop(stream->ctx);
	return(retVal);
}
duk_ret_t ILibDuktape_Stream_Writable_EndSink_finish(duk_context *ctx)
{
	duk_push_current_function(ctx);
	ILibDuktape_WritableStream *ws = (ILibDuktape_WritableStream*)Duktape_GetPointerProperty(ctx, -1, "ptr");
	if (ILibMemory_CanaryOK(ws))
	{
		ILibDuktape_WritableStream_Finish(ws);
	}
	return(0);
}
void ILibDuktape_Stream_Writable_EndSink(struct ILibDuktape_WritableStream *stream, void *user)
{
	duk_push_this(stream->ctx);															// [writable]
	duk_get_prop_string(stream->ctx, -1, "_final");										// [writable][_final]
	duk_swap_top(stream->ctx, -2);														// [_final][this]
	duk_push_c_function(stream->ctx, ILibDuktape_Stream_Writable_EndSink_finish, 0);	// [_final][this][callback]
	duk_push_pointer(stream->ctx, stream); duk_put_prop_string(stream->ctx, -2, "ptr");
	if (duk_pcall_method(stream->ctx, 1) != 0) { ILibDuktape_Process_UncaughtExceptionEx(stream->ctx, "stream.writable._final(): "); }
	duk_pop(stream->ctx);								// ...
}
duk_ret_t ILibDuktape_Stream_newWritable(duk_context *ctx)
{
	ILibDuktape_WritableStream *WS;
	duk_push_object(ctx);						// [Writable]
	ILibDuktape_WriteID(ctx, "stream.writable");
	WS = ILibDuktape_WritableStream_Init(ctx, ILibDuktape_Stream_Writable_WriteSink, ILibDuktape_Stream_Writable_EndSink, NULL);
	WS->JSCreated = 1;

	duk_push_pointer(ctx, WS);
	duk_put_prop_string(ctx, -2, ILibDuktape_Stream_WritablePtr);

	if (duk_is_object(ctx, 0))
	{
		void *h = Duktape_GetHeapptrProperty(ctx, 0, "write");
		if (h != NULL) { duk_push_heapptr(ctx, h); duk_put_prop_string(ctx, -2, "_write"); }
		h = Duktape_GetHeapptrProperty(ctx, 0, "final");
		if (h != NULL) { duk_push_heapptr(ctx, h); duk_put_prop_string(ctx, -2, "_final"); }
	}
	return(1);
}
void ILibDuktape_Stream_Duplex_PauseSink(ILibDuktape_DuplexStream *stream, void *user)
{
	ILibDuktape_Stream_PauseSink(stream->readableStream, user);
}
void ILibDuktape_Stream_Duplex_ResumeSink(ILibDuktape_DuplexStream *stream, void *user)
{
	ILibDuktape_Stream_ResumeSink(stream->readableStream, user);
}
int ILibDuktape_Stream_Duplex_UnshiftSink(ILibDuktape_DuplexStream *stream, int unshiftBytes, void *user)
{
	return(ILibDuktape_Stream_UnshiftSink(stream->readableStream, unshiftBytes, user));
}
ILibTransport_DoneState ILibDuktape_Stream_Duplex_WriteSink(ILibDuktape_DuplexStream *stream, char *buffer, int bufferLen, void *user)
{
	return(ILibDuktape_Stream_Writable_WriteSink(stream->writableStream, buffer, bufferLen, user));
}
void ILibDuktape_Stream_Duplex_EndSink(ILibDuktape_DuplexStream *stream, void *user)
{
	ILibDuktape_Stream_Writable_EndSink(stream->writableStream, user);
}

duk_ret_t ILibDuktape_Stream_newDuplex(duk_context *ctx)
{
	ILibDuktape_DuplexStream *DS;
	duk_push_object(ctx);						// [Duplex]
	ILibDuktape_WriteID(ctx, "stream.Duplex");
	DS = ILibDuktape_DuplexStream_InitEx(ctx, ILibDuktape_Stream_Duplex_WriteSink, ILibDuktape_Stream_Duplex_EndSink, ILibDuktape_Stream_Duplex_PauseSink, ILibDuktape_Stream_Duplex_ResumeSink, ILibDuktape_Stream_Duplex_UnshiftSink, NULL);
	DS->writableStream->JSCreated = 1;

	duk_push_pointer(ctx, DS->writableStream);
	duk_put_prop_string(ctx, -2, ILibDuktape_Stream_WritablePtr);

	duk_push_pointer(ctx, DS->readableStream);
	duk_put_prop_string(ctx, -2, ILibDuktape_Stream_ReadablePtr);
	ILibDuktape_CreateInstanceMethod(ctx, "push", ILibDuktape_Stream_Push, DUK_VARARGS);
	ILibDuktape_EventEmitter_AddOnceEx3(ctx, -1, "end", ILibDuktape_Stream_EndSink);

	if (duk_is_object(ctx, 0))
	{
		void *h = Duktape_GetHeapptrProperty(ctx, 0, "write");
		if (h != NULL) { duk_push_heapptr(ctx, h); duk_put_prop_string(ctx, -2, "_write"); }
		else
		{
			ILibDuktape_CreateEventWithSetterEx(ctx, "_write", ILibDuktape_Stream_readonlyError);
		}
		h = Duktape_GetHeapptrProperty(ctx, 0, "final");
		if (h != NULL) { duk_push_heapptr(ctx, h); duk_put_prop_string(ctx, -2, "_final"); }
		else
		{
			ILibDuktape_CreateEventWithSetterEx(ctx, "_final", ILibDuktape_Stream_readonlyError);
		}
		h = Duktape_GetHeapptrProperty(ctx, 0, "read");
		if (h != NULL) { duk_push_heapptr(ctx, h); duk_put_prop_string(ctx, -2, "_read"); }
		else
		{
			ILibDuktape_CreateEventWithSetterEx(ctx, "_read", ILibDuktape_Stream_readonlyError);
		}
	}
	return(1);
}
void ILibDuktape_Stream_Init(duk_context *ctx, void *chain)
{
	duk_push_object(ctx);					// [stream
	ILibDuktape_WriteID(ctx, "stream");
	ILibDuktape_CreateInstanceMethod(ctx, "Readable", ILibDuktape_Stream_newReadable, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "Writable", ILibDuktape_Stream_newWritable, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "Duplex", ILibDuktape_Stream_newDuplex, DUK_VARARGS);
}
void ILibDuktape_Polyfills_debugGC2(duk_context *ctx, void ** args, int argsLen)
{
	if (duk_ctx_is_alive((duk_context*)args[1]) && duk_ctx_is_valid((uintptr_t)args[2], ctx) && duk_ctx_shutting_down(ctx)==0)
	{
		if (g_displayFinalizerMessages) { printf("=> GC();\n"); }
		duk_gc(ctx, 0);
	}
}
duk_ret_t ILibDuktape_Polyfills_debugGC(duk_context *ctx)
{
	ILibDuktape_Immediate(ctx, (void*[]) { Duktape_GetChain(ctx), ctx, (void*)duk_ctx_nonce(ctx), NULL }, 3, ILibDuktape_Polyfills_debugGC2);
	return(0);
}
duk_ret_t ILibDuktape_Polyfills_debug(duk_context *ctx)
{
#ifdef WIN32
	if (IsDebuggerPresent()) { __debugbreak(); }
#elif defined(_POSIX)
	raise(SIGTRAP);
#endif
	return(0);
}
#ifndef MICROSTACK_NOTLS
duk_ret_t ILibDuktape_PKCS7_getSignedDataBlock(duk_context *ctx)
{
	char *hash = ILibMemory_AllocateA(UTIL_SHA256_HASHSIZE);
	char *pkeyHash = ILibMemory_AllocateA(UTIL_SHA256_HASHSIZE);
	unsigned int size, r;
	BIO *out = NULL;
	PKCS7 *message = NULL;
	char* data2 = NULL;
	STACK_OF(X509) *st = NULL;

	duk_size_t bufferLen;
	char *buffer = Duktape_GetBuffer(ctx, 0, &bufferLen);

	message = d2i_PKCS7(NULL, (const unsigned char**)&buffer, (long)bufferLen);
	if (message == NULL) { return(ILibDuktape_Error(ctx, "PKCS7 Error")); }

	// Lets rebuild the original message and check the size
	size = i2d_PKCS7(message, NULL);
	if (size < (unsigned int)bufferLen) { PKCS7_free(message); return(ILibDuktape_Error(ctx, "PKCS7 Error")); }

	out = BIO_new(BIO_s_mem());

	// Check the PKCS7 signature, but not the certificate chain.
	r = PKCS7_verify(message, NULL, NULL, NULL, out, PKCS7_NOVERIFY);
	if (r == 0) { PKCS7_free(message); BIO_free(out); return(ILibDuktape_Error(ctx, "PKCS7 Verify Error")); }

	// If data block contains less than 32 bytes, fail.
	size = (unsigned int)BIO_get_mem_data(out, &data2);
	if (size <= ILibMemory_AllocateA_Size(hash)) { PKCS7_free(message); BIO_free(out); return(ILibDuktape_Error(ctx, "PKCS7 Size Mismatch Error")); }


	duk_push_object(ctx);												// [val]
	duk_push_fixed_buffer(ctx, size);									// [val][fbuffer]
	duk_dup(ctx, -1);													// [val][fbuffer][dup]
	duk_put_prop_string(ctx, -3, "\xFF_fixedbuffer");					// [val][fbuffer]
	duk_swap_top(ctx, -2);												// [fbuffer][val]
	duk_push_buffer_object(ctx, -2, 0, size, DUK_BUFOBJ_NODEJS_BUFFER); // [fbuffer][val][buffer]
	ILibDuktape_CreateReadonlyProperty(ctx, "data");					// [fbuffer][val]
	memcpy_s(Duktape_GetBuffer(ctx, -2, NULL), size, data2, size);


	// Get the certificate signer
	st = PKCS7_get0_signers(message, NULL, PKCS7_NOVERIFY);
	
	// Get a full certificate hash of the signer
	X509_digest(sk_X509_value(st, 0), EVP_sha256(), (unsigned char*)hash, NULL);
	X509_pubkey_digest(sk_X509_value(st, 0), EVP_sha256(), (unsigned char*)pkeyHash, NULL); 

	sk_X509_free(st);
	
	// Check certificate hash with first 32 bytes of data.
	if (memcmp(hash, Duktape_GetBuffer(ctx, -2, NULL), ILibMemory_AllocateA_Size(hash)) != 0) { PKCS7_free(message); BIO_free(out); return(ILibDuktape_Error(ctx, "PKCS7 Certificate Hash Mismatch Error")); }
	char *tmp = ILibMemory_AllocateA(1 + (ILibMemory_AllocateA_Size(hash) * 2));
	util_tohex(hash, (int)ILibMemory_AllocateA_Size(hash), tmp);
	duk_push_object(ctx);												// [fbuffer][val][cert]
	ILibDuktape_WriteID(ctx, "certificate");
	duk_push_string(ctx, tmp);											// [fbuffer][val][cert][fingerprint]
	ILibDuktape_CreateReadonlyProperty(ctx, "fingerprint");				// [fbuffer][val][cert]
	util_tohex(pkeyHash, (int)ILibMemory_AllocateA_Size(pkeyHash), tmp);
	duk_push_string(ctx, tmp);											// [fbuffer][val][cert][publickeyhash]
	ILibDuktape_CreateReadonlyProperty(ctx, "publicKeyHash");			// [fbuffer][val][cert]

	ILibDuktape_CreateReadonlyProperty(ctx, "signingCertificate");		// [fbuffer][val]

	// Approved, cleanup and return.
	BIO_free(out);
	PKCS7_free(message);

	return(1);
}
duk_ret_t ILibDuktape_PKCS7_signDataBlockFinalizer(duk_context *ctx)
{
	char *buffer = Duktape_GetPointerProperty(ctx, 0, "\xFF_signature");
	if (buffer != NULL) { free(buffer); }
	return(0);
}
duk_ret_t ILibDuktape_PKCS7_signDataBlock(duk_context *ctx)
{
	duk_get_prop_string(ctx, 1, "secureContext");
	duk_get_prop_string(ctx, -1, "\xFF_SecureContext2CertBuffer");
	struct util_cert *cert = (struct util_cert*)Duktape_GetBuffer(ctx, -1, NULL);
	duk_size_t bufferLen;
	char *buffer = (char*)Duktape_GetBuffer(ctx, 0, &bufferLen);

	BIO *in = NULL;
	PKCS7 *message = NULL;
	char *signature = NULL;
	int signatureLength = 0;

	// Sign the block
	in = BIO_new_mem_buf(buffer, (int)bufferLen);
	message = PKCS7_sign(cert->x509, cert->pkey, NULL, in, PKCS7_BINARY);
	if (message != NULL)
	{
		signatureLength = i2d_PKCS7(message, (unsigned char**)&signature);
		PKCS7_free(message);
	}
	if (in != NULL) BIO_free(in);
	if (signatureLength <= 0) { return(ILibDuktape_Error(ctx, "PKCS7_signDataBlockError: ")); }

	duk_push_external_buffer(ctx);
	duk_config_buffer(ctx, -1, signature, signatureLength);
	duk_push_buffer_object(ctx, -1, 0, signatureLength, DUK_BUFOBJ_NODEJS_BUFFER);
	duk_push_pointer(ctx, signature);
	duk_put_prop_string(ctx, -2, "\xFF_signature");
	ILibDuktape_CreateFinalizer(ctx, ILibDuktape_PKCS7_signDataBlockFinalizer);

	return(1);
}
void ILibDuktape_PKCS7_Push(duk_context *ctx, void *chain)
{
	duk_push_object(ctx);
	ILibDuktape_CreateInstanceMethod(ctx, "getSignedDataBlock", ILibDuktape_PKCS7_getSignedDataBlock, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "signDataBlock", ILibDuktape_PKCS7_signDataBlock, DUK_VARARGS);
}

extern uint32_t crc32c(uint32_t crc, const unsigned char* buf, uint32_t len);
extern uint32_t crc32(uint32_t crc, const unsigned char* buf, uint32_t len);
duk_ret_t ILibDuktape_Polyfills_crc32c(duk_context *ctx)
{
	duk_size_t len;
	char *buffer = Duktape_GetBuffer(ctx, 0, &len);
	uint32_t pre = duk_is_number(ctx, 1) ? duk_require_uint(ctx, 1) : 0;
	duk_push_uint(ctx, crc32c(pre, (unsigned char*)buffer, (uint32_t)len));
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_crc32(duk_context *ctx)
{
	duk_size_t len;
	char *buffer = Duktape_GetBuffer(ctx, 0, &len);
	uint32_t pre = duk_is_number(ctx, 1) ? duk_require_uint(ctx, 1) : 0;
	duk_push_uint(ctx, crc32(pre, (unsigned char*)buffer, (uint32_t)len));
	return(1);
}
#endif
duk_ret_t ILibDuktape_Polyfills_Object_hashCode(duk_context *ctx)
{
	duk_push_this(ctx);
	duk_push_string(ctx, Duktape_GetStashKey(duk_get_heapptr(ctx, -1)));
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Array_peek(duk_context *ctx)
{
	duk_push_this(ctx);				// [Array]
	duk_get_prop_index(ctx, -1, (duk_uarridx_t)duk_get_length(ctx, -1) - 1);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_Object_keys(duk_context *ctx)
{
	duk_push_this(ctx);														// [obj]
	duk_push_array(ctx);													// [obj][keys]
	duk_enum(ctx, -2, DUK_ENUM_OWN_PROPERTIES_ONLY);						// [obj][keys][enum]
	while (duk_next(ctx, -1, 0))											// [obj][keys][enum][key]
	{
		duk_array_push(ctx, -3);											// [obj][keys][enum]
	}
	duk_pop(ctx);															// [obj][keys]
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_function_getter(duk_context *ctx)
{
	duk_push_this(ctx);			// [Function]
	duk_push_true(ctx);
	duk_put_prop_string(ctx, -2, ILibDuktape_EventEmitter_InfrastructureEvent);
	return(1);
}
void ILibDuktape_Polyfills_function(duk_context *ctx)
{
	duk_get_prop_string(ctx, -1, "Function");										// [g][Function]
	duk_get_prop_string(ctx, -1, "prototype");										// [g][Function][prototype]
	ILibDuktape_CreateEventWithGetter(ctx, "internal", ILibDuktape_Polyfills_function_getter);
	duk_pop_2(ctx);																	// [g]
}
void ILibDuktape_Polyfills_object(duk_context *ctx)
{
	// Polyfill Object._hashCode() 
	duk_get_prop_string(ctx, -1, "Object");											// [g][Object]
	duk_get_prop_string(ctx, -1, "prototype");										// [g][Object][prototype]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Object_hashCode, 0);				// [g][Object][prototype][func]
	ILibDuktape_CreateReadonlyProperty(ctx, "_hashCode");							// [g][Object][prototype]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Object_keys, 0);					// [g][Object][prototype][func]
	ILibDuktape_CreateReadonlyProperty(ctx, "keys");								// [g][Object][prototype]
	duk_pop_2(ctx);																	// [g]

	duk_get_prop_string(ctx, -1, "Array");											// [g][Array]
	duk_get_prop_string(ctx, -1, "prototype");										// [g][Array][prototype]
	duk_push_c_function(ctx, ILibDuktape_Polyfills_Array_peek, 0);					// [g][Array][prototype][peek]
	ILibDuktape_CreateReadonlyProperty(ctx, "peek");								// [g][Array][prototype]
	duk_pop_2(ctx);																	// [g]
}


#ifndef MICROSTACK_NOTLS
void ILibDuktape_bignum_addBigNumMethods(duk_context *ctx, BIGNUM *b);
duk_ret_t ILibDuktape_bignum_toString(duk_context *ctx)
{
	duk_push_this(ctx);
	BIGNUM *b = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	if (b != NULL)
	{
		char *numstr = BN_bn2dec(b);
		duk_push_string(ctx, numstr);
		OPENSSL_free(numstr);
		return(1);
	}
	else
	{
		return(ILibDuktape_Error(ctx, "Invalid BIGNUM"));
	}
}
duk_ret_t ILibDuktape_bignum_add(duk_context* ctx)
{
	BIGNUM *ret = BN_new();
	BIGNUM *r1, *r2;

	duk_push_this(ctx);
	r1 = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	r2 = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");

	BN_add(ret, r1, r2);
	ILibDuktape_bignum_addBigNumMethods(ctx, ret);
	return(1);
}
duk_ret_t ILibDuktape_bignum_sub(duk_context* ctx)
{
	BIGNUM *ret = BN_new();
	BIGNUM *r1, *r2;

	duk_push_this(ctx);
	r1 = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	r2 = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");

	BN_sub(ret, r1, r2);
	ILibDuktape_bignum_addBigNumMethods(ctx, ret);
	return(1);
}
duk_ret_t ILibDuktape_bignum_mul(duk_context* ctx)
{
	BN_CTX *bx = BN_CTX_new();
	BIGNUM *ret = BN_new();
	BIGNUM *r1, *r2;

	duk_push_this(ctx);
	r1 = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	r2 = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");
	BN_mul(ret, r1, r2, bx);
	BN_CTX_free(bx);
	ILibDuktape_bignum_addBigNumMethods(ctx, ret);
	return(1);
}
duk_ret_t ILibDuktape_bignum_div(duk_context* ctx)
{
	BN_CTX *bx = BN_CTX_new();
	BIGNUM *ret = BN_new();
	BIGNUM *r1, *r2;

	duk_push_this(ctx);
	r1 = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	r2 = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");
	BN_div(ret, NULL, r1, r2, bx);

	BN_CTX_free(bx);
	ILibDuktape_bignum_addBigNumMethods(ctx, ret);
	return(1);
}
duk_ret_t ILibDuktape_bignum_mod(duk_context* ctx)
{
	BN_CTX *bx = BN_CTX_new();
	BIGNUM *ret = BN_new();
	BIGNUM *r1, *r2;

	duk_push_this(ctx);
	r1 = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	r2 = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");
	BN_div(NULL, ret, r1, r2, bx);

	BN_CTX_free(bx);
	ILibDuktape_bignum_addBigNumMethods(ctx, ret);
	return(1);
}
duk_ret_t ILibDuktape_bignum_cmp(duk_context *ctx)
{
	BIGNUM *r1, *r2;
	duk_push_this(ctx);
	r1 = (BIGNUM*)Duktape_GetPointerProperty(ctx, -1, "\xFF_BIGNUM");
	r2 = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");
	duk_push_int(ctx, BN_cmp(r2, r1));
	return(1);
}

duk_ret_t ILibDuktape_bignum_finalizer(duk_context *ctx)
{
	BIGNUM *b = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");
	if (b != NULL)
	{
		BN_free(b);
	}
	return(0);
}
void ILibDuktape_bignum_addBigNumMethods(duk_context *ctx, BIGNUM *b)
{
	duk_push_object(ctx);
	duk_push_pointer(ctx, b); duk_put_prop_string(ctx, -2, "\xFF_BIGNUM");
	ILibDuktape_CreateProperty_InstanceMethod(ctx, "toString", ILibDuktape_bignum_toString, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "add", ILibDuktape_bignum_add, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "sub", ILibDuktape_bignum_sub, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "mul", ILibDuktape_bignum_mul, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "div", ILibDuktape_bignum_div, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "mod", ILibDuktape_bignum_mod, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "cmp", ILibDuktape_bignum_cmp, 1);

	duk_push_c_function(ctx, ILibDuktape_bignum_finalizer, 1); duk_set_finalizer(ctx, -2);
	duk_eval_string(ctx, "(function toNumber(){return(parseInt(this.toString()));})"); duk_put_prop_string(ctx, -2, "toNumber");
}
duk_ret_t ILibDuktape_bignum_random(duk_context *ctx)
{
	BIGNUM *r = (BIGNUM*)Duktape_GetPointerProperty(ctx, 0, "\xFF_BIGNUM");
	BIGNUM *rnd = BN_new();

	if (BN_rand_range(rnd, r) == 0) { return(ILibDuktape_Error(ctx, "Error Generating Random Number")); }
	ILibDuktape_bignum_addBigNumMethods(ctx, rnd);
	return(1);
}
duk_ret_t ILibDuktape_bignum_fromBuffer(duk_context *ctx)
{
	char *endian = duk_get_top(ctx) > 1 ? Duktape_GetStringPropertyValue(ctx, 1, "endian", "big") : "big";
	duk_size_t len;
	char *buffer = Duktape_GetBuffer(ctx, 0, &len);
	BIGNUM *b;

	if (strcmp(endian, "big") == 0)
	{
		b = BN_bin2bn((unsigned char*)buffer, (int)len, NULL);
	}
	else if (strcmp(endian, "little") == 0)
	{
#ifdef OLDSSL
		return(ILibDuktape_Error(ctx, "Invalid endian specified"));
#endif
		b = BN_lebin2bn((unsigned char*)buffer, (int)len, NULL);
	}
	else
	{
		return(ILibDuktape_Error(ctx, "Invalid endian specified"));
	}

	ILibDuktape_bignum_addBigNumMethods(ctx, b);
	return(1);
}

duk_ret_t ILibDuktape_bignum_func(duk_context *ctx)
{	
	BIGNUM *b = NULL;
	BN_dec2bn(&b, duk_require_string(ctx, 0));
	ILibDuktape_bignum_addBigNumMethods(ctx, b);
	return(1);
}
void ILibDuktape_bignum_Push(duk_context *ctx, void *chain)
{
	duk_push_c_function(ctx, ILibDuktape_bignum_func, DUK_VARARGS);
	duk_push_c_function(ctx, ILibDuktape_bignum_fromBuffer, DUK_VARARGS); duk_put_prop_string(ctx, -2, "fromBuffer");
	duk_push_c_function(ctx, ILibDuktape_bignum_random, DUK_VARARGS); duk_put_prop_string(ctx, -2, "random");
	
	char randRange[] = "exports.randomRange = function randomRange(low, high)\
						{\
							var result = exports.random(high.sub(low)).add(low);\
							return(result);\
						};";
	ILibDuktape_ModSearch_AddHandler_AlsoIncludeJS(ctx, randRange, sizeof(randRange) - 1);
}
void ILibDuktape_dataGenerator_onPause(struct ILibDuktape_readableStream *sender, void *user)
{

}
void ILibDuktape_dataGenerator_onResume(struct ILibDuktape_readableStream *sender, void *user)
{
	SHA256_CTX shctx;

	char *buffer = (char*)user;
	size_t bufferLen = ILibMemory_Size(buffer);
	int val;

	while (sender->paused == 0)
	{
		duk_push_heapptr(sender->ctx, sender->object);
		val = Duktape_GetIntPropertyValue(sender->ctx, -1, "\xFF_counter", 0);
		duk_push_int(sender->ctx, (val + 1) < 255 ? (val+1) : 0); duk_put_prop_string(sender->ctx, -2, "\xFF_counter");
		duk_pop(sender->ctx);

		//util_random((int)(bufferLen - UTIL_SHA256_HASHSIZE), buffer + UTIL_SHA256_HASHSIZE);
		memset(buffer + UTIL_SHA256_HASHSIZE, val, bufferLen - UTIL_SHA256_HASHSIZE);


		SHA256_Init(&shctx);
		SHA256_Update(&shctx, buffer + UTIL_SHA256_HASHSIZE, bufferLen - UTIL_SHA256_HASHSIZE);
		SHA256_Final((unsigned char*)buffer, &shctx);
		ILibDuktape_readableStream_WriteData(sender, buffer, (int)bufferLen);
	}
}
duk_ret_t ILibDuktape_dataGenerator_const(duk_context *ctx)
{
	int bufSize = (int)duk_require_int(ctx, 0);
	void *buffer;

	if (bufSize <= UTIL_SHA256_HASHSIZE)
	{
		return(ILibDuktape_Error(ctx, "Value too small. Must be > %d", UTIL_SHA256_HASHSIZE));
	}

	duk_push_object(ctx);
	duk_push_int(ctx, 0); duk_put_prop_string(ctx, -2, "\xFF_counter");
	buffer = Duktape_PushBuffer(ctx, bufSize);
	duk_put_prop_string(ctx, -2, "\xFF_buffer");
	ILibDuktape_ReadableStream_Init(ctx, ILibDuktape_dataGenerator_onPause, ILibDuktape_dataGenerator_onResume, buffer)->paused = 1;
	return(1);
}
void ILibDuktape_dataGenerator_Push(duk_context *ctx, void *chain)
{
	duk_push_c_function(ctx, ILibDuktape_dataGenerator_const, DUK_VARARGS);
}
#endif

void ILibDuktape_Polyfills_JS_Init(duk_context *ctx)
{
	// {{ BEGIN AUTO-GENERATED BODY
	duk_peval_string_noresult(ctx, "addCompressedModule('PE_Parser', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('_agentNodeId', Buffer.from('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', 'base64'), '2026-12-04T13:44:07.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('_agentStatus', Buffer.from('eJydVsFu2zgQvfsreCOFehWjycnebJGmAZqicNI2xR7WC0OWRjZdmlRJyokR+N93SEsyJdtJuzrYEDnzZobvzYi9daJJodWKGyCXRMPPkmtgtFqi0ajnLKTKgGehwTSZg7RjXL/NaMQqO16k94ldoCECpGBMXIjE5kqvyOUloY9cnr+l5B1hdIJPPJkUvIDJhJI3dYg3hP7x4er2/ppGZEhYDZM+Zixym2fV5qjXy0uZWq4kyRKbfExkJkCzdFHKH1HvuUfwcSkJkCP/wnOy241xaY5J/kkuIvJM7IKbuJRmwXNbuY+wTltqOSLbxpWhF9a1Q9CQZN9vpT1/+/mGDaKI/EVC6F+AbfJzyTe4RvAU2EXfZY3VXkSjxq5INkIljgNZCrFbt3rj/3fVumdv9enb3TguEm2AuRCxVd+s5nLOogp0V1qa2HRBGEQdIJ9+pYJ4qmHJ6K1cJwIp+gqmUBL18hVS4GvIaIXonqrCIMJhkmdnXXTDqsTxZE0p7Lv265CGIV5z7nuLY1U+hVV2qHWnjZJ4ncaaJPRAMzxNRNruxfizBL25cs3B1GzZx0aANf5iV4SqxGNyTMJj3XysAWBYRR8Nlk14V6PvPTNqFpZ+YYnBq0IRMZ5iRFx/JukqGxLqU6F9DChKGBK3ud33gkvMdaWTU5d9B5YKjkWEPS/B0ihOUfwWrpWU4BNmz766of+tAbHH61lQbWzbIqngY/Sn6Q4LM90fQtQY77NqyHdOTtToEfR+EKBlCTI7AX0If0L6qVCmrXOvIDeFwgXHrCPgfZnnoOMcMZjvQ+Nbj+cbVtMUdbCc66zM986JECr1KlvWcmx7oHX8qLmFZhDVhk7LfTLo2C/jVBUbhm79ZrC0SvZgbj/Y3LbaCISBl5TiJHWUZQ0rtYYrIT5zY0GCNhWBx0VxzNyxeFpCL6qhY3taD0ek9poOWhr4n/z/Hve/w/spzoMT6bK+7XUMwtuBbWYNDnk3qSx6bYNPsbGJtqyedNjYRgmIhZoz+sVNIzwF8jfMyL0o59ybW4jjuD7RuVCzRMRTt14ai7cGYsA+8BWo0rIuZXu6WoG+y2QmgFjllm2S2iBiEMs99fViCk/csvoE+uR8MBjUxAYDvZ5UmAMOQrsA2R3be4Nuim7k+jleTVyc0ruxTv8Z3z2Q67vx+Ob64ebDv7S+dRwUFhxcFQcyLBMnPTKPYAefYcLC5DMwqeaFVdrQVqZ13QclrV8qKExtHYRupXx4NWjnZJFabI1c/WpG7tw6kY+YOasut87M3wNet/OaXqmsxCDwVChtjf+senUPd3/9nTCGgT7w6/of43pU5w==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('agent-installer', Buffer.from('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', 'base64'), '2026-12-04T13:44:07.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('child-container', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('clipboard', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('crc32-stream', Buffer.from('eJyNVMGO2jAQvfsrRlwIqzQgegOtKprdqlFXUBG2qz1VxpkEt8FObWezCPHvnYSAku4e6osZv8eb98ZWxjcs1MXByGznYDqZTiBSDnMItSm04U5qxdiDFKgsJlCqBA24HcKi4IK2FvHhBxpLXJgGE/BqwqCFBqM5O+gS9vwASjsoLZKAtJDKHAFfBRYOpAKh90UuuRIIlXS7pkkrEbDnVkBvHScuJ3ZBVdplAXeMAa2dc8VsPK6qKuCNy0CbbJyfWXb8EIX3y/j+Azll7FHlaC0Y/FNKQwG3B+AF+RB8S+5yXoE2wDODhDld+6yMdFJlPliduoobZIm0zsht6XoDuriipF0CjYgrGCxiiOIBfF7EUeyzp2jzdfW4gafFer1YbqL7GFZrCFfLu2gTrZZUfYHF8hm+Rcs7H5DGQ03wtTC1dzIo69FhErAYsdc81WcztkAhUykokcpKniFk+gWNoiBQoNlLW1+eJWsJy+Veuubi7ds4AbsZM/bCDTzRHJoh3V6m5w0pJvL9cBRcwDljLC2VqNVAEOjQowcQrsOPUzFix+a+ajWDjoQUVlddr8Hqdbz+qlc9f5zBVdUTu1L99iHNS7sb9aj9P9arfnjBT1Eag6pueK4bOyF8IoeCfF0Ue+QRzM7w++j8TavGj/cPcPJ7ZSoVz7tZ/ivE+8rX6tQiNNJu1EnntA18C9e7oPDOlEghU55bPHNX218oXJAg+cTvRtNLcQePFHwYvvC8xKEPR8jQdSOM6IgopVH1d6A3Izh1zTUM2unkxNheJ2WOAT1qbZwla8f2vczaHU5z9hcTd3Bv', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('daemon', Buffer.from('eJyNVU1z0zAQvetXLD0QmzFOKVMO6eQQSko9lJRJAgwnRrE3iWYUyUhy004n/52Vv+KEwJBDba+e3u57u1L7r9i1zp+MWK0dXJxfnEOiHEq41ibXhjuhFWN3IkVlMYNCZWjArRFGOU/pUa9E8A2NJSxcxOcQeMBZvXQWXrEnXcCGP4HSDgqLRCAsLIVEwMcUcwdCQao3uRRcpQhb4dZlkpoiZj9qAr1wnLCc0Dl9Lbso4I4xoN/auXzQ72+325iXVcbarPqyQtn+XXI9nszGr6lSxr4qidaCwV+FMCRw8QQ8pzpSvqDqJN+CNsBXBmnNaV/n1ggn1CoCq5duyw2yTFhnxKJwBwY1VZHSLoAs4grORjNIZmfwfjRLZhH7nsxv77/O4ftoOh1N5sl4BvdTuL6ffEjmyf2Evm5gNPkBn5LJhwiQ7KEk+JgbXzsVKLx1mMVshniQfKmrYmyOqViKlBSpVcFXCCv9gEaREMjRbIT1zbNUWsak2AhXNt7+KSdmr/qMsWWhUo8A6zJduFvaJ9EEacieyxaIpR8CYeOcDFKueei8pI2rXSE8Q250SiLqSOzNRaK5gh3b7bPgo9jn0Bn+LU3Dnxpu11O0jhsHL1+C3wMvhnAK67nDkq3i9L8HTqI3OQyhpDiS4tYRHInjG3R0AKJTGWj+G97uaroWMqMMlKd6/wes/oADBRV+V/5FafFIQ5cEqaNBL9MKe2GzbXfQRa+yUtZV0yjo2F2HYDgEVUjpe9iG4Hl3VRfUgZYOn8DXcThv9njXDfpQixk0L74utx7AcY2DzjvsKm31YQ56+EDibS+Mx/5lTCYQLE65lAHloWaZAsPWMJoa5A5L7KFZBI4tXZDVBFJ9e+PaaNCdZq8s8EN8an9sUS6JhKJXrVfNzlxyR4d246e1txXq7UWvS6xV0JslH+fj6ededMQbNj76cDNdrRdl4GfNQ5bgI6Y3dAOf6Lrffzi7LeN+ENvq92v1GfY1ZtxxKvDgdviDi1bRmP/He6B3loCdC2EPK4wC31iKdIebbjtqaDPDfsi4WflpbUylz4eKxC/E1l//GLyJ4E3NXR+PtrmYfilN8/CIutO9bgblVFUVDuDd5btL2IWVRj9R0X52Tk9MVfxGZ4VEitL/YFeeLKjZy0dUiRpUDxqz3xT3kPA=', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('default_route', Buffer.from('eJzlVm1T4zYQ/u5fsc0wZxuCQwJ3MyVNOzne6imEGwLc3JQOo9jrRHOO5JNkHA7477dyHMgLoe23zlQf4mj1aPfZXe1KjU3nQGb3ig9HBlo7zZ8hFAZTOJAqk4oZLoXjnPIIhcYYchGjAjNC6GYsok+1UodrVJqw0Ap2wLOAWrVU89vOvcxhzO5BSAO5RlLANSQ8RcBJhJkBLiCS4yzlTEQIBTej0kilInC+VArkwDDCMkJnNEvmUcCM4wCNkTHZfqNRFEXASpaBVMNGOkXpxml4cNTrH20TU8e5EilqDQq/5VyRg4N7YBnxiNiA2KWsAKmADRXSmpGWZ6G44WJYBy0TUzCFTsy1UXyQm4UAzViRp/MAChETUOv2IezX4GO3H/brzufw8vfzq0v43L246PYuw6M+nF/AwXnvMLwMz3s0O4Zu7wv8EfYO64AUHjKCk0xZ7kSQ29BhHDh9xAXjiZyS0RlGPOEReSSGORsiDOUdKkGOQIZqzLVNniZqsZPyMTdl4vWqO4Gz2XCcJBeRBVCmRCwLfRtjwvLUXEjy0fOdhzIPd0xRYA10QORp2n6WnZyRqIq4596eoEDFozOm9Iilrj8Fhp8IdHIWHChkBnvE5w4/KTm599wwG6UZy3gQp3PwCnmGZiRjzz1BE2bHUlGG4kubTIt8pqD5d5zXf80UtyBvz2/PcdfkE8FI+Yo6b6deaqlDs9rCE2+6I7hmKXQ60Gy1/HJlGo6ZWlMerdeMW32BkR/zJEHl+QGtxldUjrut0yPPr8zY8Taz0sAyu1cZ7vjPay8cZzxR0KFFTVZKhcEhKkys23v+epLtFTVKFovChQkdUM+ieGenzX+pTLa3tri/AFtkV4ZAFkvM9mALPA6b8P6DX7c/7ZVNPAGPNv4zV5YCtJ6KHY0GHE5rAMoieBVkzf9kK+Lx0RZGMEZyN4Jf4YXT7oe3Sa3yWc+pDFNZfw/UuAyqhEW4P2es+TfG6jBluP8vCMLTatjteFqRLkpeZtN/01+inytBSUND6Xya6zwpF/lkfd+JRjyN59tMKbjNlIyoZ7p+gBOMjukG8tzGgIuGHrl1+NOlz1/VuSk3BNpQA1SBFJ4bM8MI9MzAi3wK7NMynKjQR5Ft120vitdrsRdiuWurAxEFt09hF0Mqp1X9XAT2CiLiPKO8kOPwCHRBZVAFg6as+Ao37oMteNhodjq1aqkG797Bxl4puKuBtZyRIQMb78kSPN24NwIn3NwId8Fswbg5IvmsvmdpWXY6INrjaeW4LvxW9n3YXzx+a/a8nLVm6fN8rgc6/n9nWqDRdCXDNgV9O6Fo2h6yLulVRnvH/7V8anrXRSOvykyQpcxQ+x/PkhkxerC49KLYbbn7z91gLOOcWjw9dqQy9jJ67cnx0nIG1I2+tuf0lX3iLX2rjeQNbQk9BOk0Vvqmspgp4vSWieXzu2KAgvMD3gx0hA==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('file-search', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('heci', Buffer.from('eJzFPGtz2kqy3/kVk3xYxB5WtrGTOHidUxiED3UIuMBO7lbqFCXDANoIiSsJP27i/e3bM6PHvPTAduqq6pwYaaanp6e7p7unew7+Xuv628fAWa0j1DpsHaKBF2EXdf1g6wd25PherTZ05tgL8QLtvAUOULTGqLO15/BP/KWJvuAghLaoZR4igzR4G3962zirPfo7tLEfkedHaBdiAOCEaOm4GOGHOd5GyPHQ3N9sXcf25hjdO9GaDhKDMGv/igH4t5ENbW1ovYVfS74VsqNaDcGzjqJt++Dg/v7etCmWph+sDlzWKjwYDrrWaGr9AzCt1W48F4chCvD/7pwAJnj7iOwt4DG3bwE7175HfoDsVYDhW+QTPO8DJ3K8VROF/jK6twNcWzhhFDi3u0ggUIIVzJRvACSyPfS2M0WD6Vt00ZkOps3a18H1H+Oba/S1M5l0RtcDa4rGE9Qdj3qD68F4BL/6qDP6F/pzMOo1EQbywCD4YRsQ3AFBh5AOL8zaFGNh8KXPkAm3eO4snTnMyFvt7BVGK/8OBx5MBG1xsHFCsnghoLaouc7GiejCh+p0zNrfD2q1OztAl5/ROfJ2rntGf4Y42m2FN98BPnaPW8LLxW7r4gd4FVPcqANpsL2pN8we/XRWq9WcJTK2gT+H2Zlb145gFht0fo7q94533Ko3aj/oOlMMUjizS+zhwJl/toNwbbt1YDvSKMHr8rPZhYEiPIKp3eGrwH94NOpT8rVzNTAXrtgjbvwZR2t/EbfrOZc46rp2GPbwXdip0N7ydhtoC6QjQhUsbZhStWGkXj0MfO9WGbKHgaD+Y9J/6Q+B+Ug/2pFbEz1B/owb8ARJOkkDdl0/xH8Ax7i4rCX9Zd1hL+pUatoH1VDWMp6h3/U9mHAZskDSMTC8C8KNFxMc7tyopMcE2wuCR0mzr6AOcNLuiYlGb3DZ7c96Vr9zM7xG4nOODh8O2XN0hhDX/mpiTa1RQfvWGde6Mxx2h53pFFSFvvXJmQB73B8MrXzYp2cC5l9ARw5G19ak3+laSuujQ9bamkzGk9lgNL3p9wfdASA/u4A/rQltfdRqnZF+TFtYI2sy6M4mVqeHNGicxnicCa2/TgbXOqRPhNZkZrPpH52JpYLXkZtrrwwgkDtuP76yRjPrfwbT68HoUsHmmEOiP+xczsZfrMmwc3Vl9XigIsox5cYzAN2ToJ6jjx8/gLwud96caGG0Bt09m1OuMxLdR4AEOCK6Fd/HWtWgX9h38tTJVoXrbZRCMubrnfe9iZbuLlw30oZZF/IQ7UvbmS72VrATf6L7tfnZfrjYLZc4mDr/hxvoB7wN/Htk1Nlb2B592F6CFZEE9KSALFTofGMRm6Q7RWFGZ+SngkxgkL2Fx2YENgboBA/PYbtVURF/Mahb7C1gJ6SiHJo7L1w7y8j4gW7pxNqIp1qb/YOeEpWqIimCi4kImB6VzfPgAP3pzL+HkR1EdNOl01WaxaMwetJRjFhHZZN8TfIDn+0CYJ6l7YZYGSn9q5kx3tLxYAfmGa+Q4+hHfg48LOD7BQfKCAn3FbDuG0Ye0o2tX9n05PYgUwXEQr9nO+cXO3CInWjo5KON2C/Tdl1/rmvyvDVzHW/3ULpmAo+QrUxmEfKwhS1Eg+kZsl0CWdItMNkbY4Zf4HAeONvID5oKNdU35owsYRMd8p8ymZbwdJYGG9/8YrvoDahS9PNnjJI5G9phZAUBWLlAGlmplquVlFl66QyoldJQ2qq9MyrLvXmrVPoE1p9pLxbZW0NHAnNNGzdBq23A8FvYkd1GdbINmODAUDfrG+nxV52qoeqYpd3PaYO9uoLo1UNnBYINarXJiTaoq2gXqiTLJ1tMfNaRrGl9NB5ZdT2IYjDkmYOn4rvYdMDaPTbqnz59QgKtEqyZX8lGBXqi3+K/c0go0COGZW6JpqJbTnEnnWjxz1PuFyJxt4+wcxAh4+30VNucFIydyWt+GyB9LFPnqURr7GNDmLgq5OkXkXmbGfYg441GKrfPXV5KkEQzqyPHSiXymWY1GmZIXH3jkEOE/0r63IBjddwaWkajZBlF1oqHinf034CF6AiIWJ112R7QTYNwzyTRpipfxftVMUqpnZFSwd9SZ930/Ctni2F/wExP/u1vErl0hsmngnUhT/HakAeslhsPtrjvyM4xWOSHp2rLqPNodf2dFzHhLMe9hFLkIVSHHhuFdUR4W39rlC0geVTia429T0XcnjzllCWPNFqB0ad78tVM8mCw6V4JVWlZKZIHfWLb1SugSh6VvKJu4e39WMNWmCKFDDxgKnZm3lMM86mYT6jllgr6K0jXV4zmtocIKdDGD8B0usVzm8RRiWVAAoxh5LgumNE+2KirSjJRZtNVVPuCjadTy5Ktl7OuFZbk1ezA5y0DeRI/KAp2svGue/7fZO/IqE99MBwft5iEyDGhC1OpCrkqyuWzTCDylAnS/l8KaVbdTgQakV2bC9bMKNvk0Ilu9mBKqvvS2g7XXX+BC02JHI2hM96LohXK3NX5avgAjelxgVWdDTinvsbjCQJgzsa3/8bzaNAD3SG4JPWsDZP9z0AVEgbk+jr+PHJDePntL+6tsIVKH8kIV3bAvCrms8TfYgcLJ24V9VKsjRNFoHbm4HSDvgAXigprOh9znoWijfqchYnqed+p5PBfwXVL4r5JX84TmsXvjNXOAds3NsvyYhXSSiV9yfqQ/oTjGvK+SVlv4Q8IGZmezuhjDsbd66HZHdI4bHc8Glnd6yZiuAihiKP3DR5r30vGZu5QEyVaHWZQ5kNLs0hwa7RBWuIoHDr/VOxspa7gm3ON2aSXaWncP6zuIIn6kUkxof2WiqsgyH/lmSO0KQYWSpa+iV4Jcp47qOo5IIboZvzz/KQqUcBWGHh3tgvcA8bHFkikV5V7zHMw+tIZgrBPrOnVeDS1XmGGTIGYC7wET+Uq8Lc4iB4pNzfRWyFC9pZEQGA+O9yOeVLy3rQalMUvYukDrQF/aSz7vWKi+STXhW+0Tju8ufIdcp5HZkZGOkW/o+MWaqPWYWEQR4l5vyp0beSJtwv5wzviVB9Ra24vlF8JqhZVcN3ovFP/nmQG6KNqPRzgZQ6pWidAqqP3TSR+bnCRg2fMuAg5ucfrY6eKnqQ102OSROUjYq1z3ndRvFpcl/L4dtqeKZ5075VMj2zf5I4D9Ftw5ppc2dFa2InFT0bRecELguyke2qILIkRgh+cMAqnj97cqB8s8N3BBjv1RuauIv61znetBvIwB+ahHmhyNEZ1PMnBCXfbrR+w87ECe1NLnjeZjuRO3bSg8w8TzpT3jqO+W9Ajfpb7oH69TTktL0pKd8Te1/Gkp3QmdhM1s3RdZcvq8mbQm5pkio08JEmmBcBiiRm6bBEjGZEpuqZ06P9Tf/SuHIYgIxuPesLArf8oPViU5N40TXTj0QynyEf2nLIb+pZB1u7yyVLv9uopcpQGkRjIQoGi8o6TpsOQuMe+++CpTEweGh8hppo5NTLEZkk8Qw4WkkQrw3HIUf+ZyAW6HCBuESkvZLzhOE0RsSx+foZ++81xKpwh9/2dt0D+LuFNAAj2tTdXjUHCT0YaCpKZV5+DJOAuoJpwdiaY2QHAufYAQG9TMR0oe+BvzvPzTfY9fAI2jEDDY/2OripQjf8OdO4Qbwq4D9no1lkh7Pm71TrZSUE8VjiCFSBEo4E6BQSv3rTcnBFyrwMMHm4+X+tF5RQk5Z2Gv+MpXwePyF6RFMx4fiRLIeWymBeSSRMh17LcyxmNn6LEcAT5vVlOWorRzXCo5418zlG55hZW6nuRNhTooE3c42iQuxUkWMeh8f23giV0Z+mtkkJnkJ+3GeT01VgE0J4YaUB2gXGZPXyi2LwivMQEioGY0yhwvFW57cjiPNkZtxjHkT4aWwD9i2zIZAKi0QdOsUdNPjJyE4kfyRKCPo9Cczyb9L5O0M+CBqPx6GI47v4pK4pfb+ll66pqNkpQ1ZZiGW2Sk0iTQZMFboqZhD/FVMGmkgv4U8n2oypCSOlrapP3VG+U7UvRi8wurawlfFYoaWrPrOMLjK6eNe1OBlfX44kyesaakSBQ7O9KAZSMJjTS+0pRDAnWXuGFFAjhtwzGjMaRt1FAk3dE8C/0zMvw1gcJNKjFkJ7S4PjCCedJjDVTX9lbQ14E2MG7LrY9tNsi23URy96maf8oU3dh2l7inN5gGseVhbMQ/RlIZb0oq1MlqYwooipbW1HSVYA3QFEl7yobRJseJyhVku5OdXKFrsoUkhoIvhF/zFJONjkuKc7/4ED6idJQPCpqmGWtLopS4IpycrljXBqT2HsRFInICWJosCyhay6iJZPL9EhW45CPbF4Emld2OixLFpAcyFdbuuL0xaK1k47hn7d+2rhswRpq8iWrL6KE8fMXMgfrghjnSxf0q5IclbuiUnD4F2g+fcBaM/8CElaGkXeQ8QwiEvNzX4X2Ai55XS1P/58dbscqWti8Y609h+2UeL3bXXSRnMbuIu4XOeG+teff5S2ezv9xi31SxZG0oaZ8MoZgzXfjJsyiZ1WCikVPY29nws+tHWz4s3rysBgYvDw5Qw76J7KD1W5DuDA+yqQBrLwNjAJkuSVpv2/OX7zhWauwS5YZF8jgyZiesfKUTpILOSqxPkloxwlprUu4sWmNnKSqBPhLx3UNxY/gxmK2HtdF43OobMZXvSgsSF8pLixLHZCORRTkMycsVSk0Z6Pe0KT6Mx4tQJ6taVJPU7mh6G+QJ2Fkk9TmJmfFtJPWZRF4JvmT4c8yULgaHzKJNuLEra2TunaO9LXTv2J82rFkPAmWsCEMrq0Iks051HeCMEI0qYPUGqN7jLy4CjnEYK+TyNuStvE9cVdhg5FG4rhbjL8LJnqqkFKNRHvx+oiBEVJZfqgT0/FmzsxezLCF0J5bf6GrvZBKL+pyroF27MIKC32PnMIKbV2FunfRSAs7DhET05JFZ5nNcres/OI8v/xCHyt9foGCPvH0JaUHuWUHegTUJNJ9Tw5o1GBH8CdEN5lWyE/8i4LH3G/FyYoAOS1keFkdQ34u5dyO5msD62lQCUWtxVNtcEo/ZYcomIemQ946k0dgFC4/OOb2qkc/5MnNOc2njwbZkpRZTY+jZ02vYkpr9bMv+Y2WHDnnKnuRYQ8S5E6fabUqxzM62SyYhcYGSRBocphXy8OhgrfTSJ4egcTUZakzsEHYu9U6sujdKcSibyJtRro2u1C7SxTVrehRAgtlSqsOSEUCM1PCxDYpXzHOOlE2LNlK4Z+SFHwpeVoxdciT7jvSBRIaAzcprGLWobrPJd+pwdjI2tPfMU2L+rHdg+vIXqQ90wpZpVKCcyKFmiDBdBOLhSTbjWxktK49MRzkiii6DBkBpSJLepYyGF0y5cKuC8gpj6sryfNiwLjcqSsOfeqtivReDs26qivCTwDWQzMfbjXk4IzulOhXVSwj402RbZvNsrNY4EVxnGYfgw/fPcOq1o9bWNZMuxTUNeO7SjXM0Ewyq9VLE2bJ119ehcFE81kFGOQpcGrFIwpKPJ2jzrGzlhI0apLSo2CBgJDxX212iddTiUKSQOfqJ6ldVopANAhpEWFPKEzI8Uczp+YwT19INb3cAFxJ7z17Ix+JSlqQq7g9pwubKPKC2tym2qhCbSuNXJUDT9xvonEqNme3elTwMuMy2hLsc/1NDf7Va2f1ikkFWFIe+yJbVlr7CuWtxUWneTpGCRPrtVa+KElCJEuJbh5oGvfh70WQne2cHHfY5eSWOQfCBSEHJfw18pnCDIUPaewhkdgq4YfXDztIlJDVlJo4Uhx2KN5ARB2VHwIo116a1Vc0WNnVAjIpKtblK46HCvn8PNFcpdcb6NWWnpQJB1S/BUAH4aWF//mRgucV+FeoRX61WMb+io881Sru2TwqkPbT4e9krm3dJVT5M95bx5IoGz3sneIIFCl1jxQ1qzQSzRUWgyy1VRB3Ac4hOcuRtzOu0Fpz24FGRdCAbKYF6M1ZvIOV3qISezbqRSkcYZX7SrToKVeWVDVUkhtKnmEUKHtFwfUjEu/mXDXyHItsb5Oo3J6rplJUQd3LDnqRM1Mu/vlin5/upLksQ1njl1yCkUcf+V60Qq2QpwiUyErZka0qyqIXl5XTCRZIkU+WXFSY5aok2kfy1iTvT1Fkqjfne6Ai6v8RbvxKD575VMMz/poALm80vhPViTMdfgBsMAYqXO+rrxOmcOJ65dkXazIdjEd1rk6YXSVqwX8pPsWAxIJ5LagTCuopF+8k6eBleL8KxodHMa6U6KSmKIyJrodJWwDMzmcBUJK+EPgbo94CMvRPj1oXHy5OWr2Ti063c3ry3jrs99+/Oz066ZLy8TUGAtChi8cZfrZyx+lddE6Oj99/+PD+8ASGsi6OO/2Lbr/b+nhhWR86H8RxKl4SXYwOWY1cfI5P+v3ekdV6d3p80vl48vH0tNc5td5/PHrXtQCldyI+JD1l4y92oCnxA0mMp4RH6X0ZyTFykwXL2yheTlpc2EYxRuwYvM3f+YpyF08cronepin5pHKeTn+FI/4aTllX8WcgalR1Kx7OGw3lPF7dEhdKH7WaQpu0IZuynKUjH1P+0HRXryeNtXkNFue/QVgAHQ==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('http-digest', Buffer.from('eJzFGl1z27jxnb8C1sORujC05fQ6bXROx1Gcia6p3ImSem48Hg9NQhLPFMEjQStqxv+9iy8SIEHJ8uWmeoglYHexu9hd7EeOf3QmJN8WyXJF0enJ6O9omlGcogkpclKENCGZ43xMIpyVOEZVFuMC0RVG53kYwR+546P/4KIEWHQanCCPAQzk1mA4drakQutwizJCUVViIJCUaJGkGOGvEc4pSjIUkXWeJmEWYbRJ6IofIkkEzq+SALmjIcCGAJ3Dr4UOhULqOAg+K0rz18fHm80mCDmXASmWx6mAKo8/TicXs/nFS+DUcb5kKS5LVODfq6QAAe+2KMyBjyi8A+7ScINIgcJlgWGPEsbnpkhoki19VJIF3YQFduKkpEVyV1FDQYorkFQHABWFGRqcz9F0PkBvz+fTue9cTT9/uPzyGV2df/p0Pvs8vZijy09ocjl7N/08vZzBr/fofPYr+ud09s5HGNQDh+CvecF4BwYTpjocB84cY+PwBRHMlDmOkkUSgUTZsgqXGC3JAy4yEATluFgnJbu8EliLnTRZJ5RffNkVJ3B+PHYc5yEsuCK4ls6U+jwX5MTh2h0GV3JzzEHX8U861L/e/TRXgBH8pdgDI3EWVRaxYxFcWXR/8YAz+p4UoOIY2PTiZIlL+glowB9QAtuehWs8dL7xW08WyIQJUlA7znAxIVVGvQYBvUEnQ44jMNmHcYnlacBqzcqtWvSGNWyDpTBzQLlWkMFtfdTN2ABlt+Ex+ATgT8bw52cUFstqDeBlkOJsSVdj9OJFMkTfUB7kVbny6v3r5GY4Ro8GwdvmTFN0DFcYMEPeen0wPsqHDXuPzVeLHMBu/d0GaBAGYON3g2DyeFvILyRrLsevqUrmHp1HzTKW7D7BXs4ruvqAQzDO0kvWJXgjybnF+vIQZRVM2yEAj53aSBg8OjpDWZWmbTNgoMD/N7DVMF2/5jA+hC2ISuoHyUNgW/36neTiq65B7h2bDRBiZwUrwei1e3V19ZJxDrJCgKHYvTFxKLkHHwM0FrpKcGl68dVzfXcoua/NLUyKskHVzArikyDSZ60cFU4QUGBT4hzPPXOHprEyVXFoaZjo7AydDg0QkzT7lBC6o5VEvD65CSj5SDbggmEJPh5AFFx7w2EHrUuIfSJAQq64T3Eh7msroLq5gAOBdOL4Ucv92tI1KMApE88duMzzDFLNj6Cs7lgch1g08vV1qZ+XaNRxUP1zB9D3do6EpNzM9onIgQ4TkaNYRFSkmh8WEcX69xJROM8+GQXUYUIKHIuUNTHtl0VOufG9BIW4sENK5qwA8WQJAdaUTCDDv6YkbOGJEmgURABA8Bj/RpLMc+GLXPPbQaHNmIy6AaOmQqpSfHNCkkVpFeNSBx+ifyAdW0TRXRzjlGVTQhsNSZed9TLJqDtsndzsPJOqneJOaj12YSI0v5pvIsoFt/IBEk9WA8K4bD1VjOcjT8Lr6JzrAtOqyBSrj60MSQAKqXRFoR9+qC+FZLhcEXoBbxXdMjB1uTVpdHyM3hPxvjJ0H20wymSmvApLkcNjQeCOxFuWMzMuACwmmUsB6AGULxDXFY/yjLZTP92QwOUjTT7FHBQRRcYSkxfIfe3Cv1rMVkttnDwsyw0pYqFXjqDIQ34alNss+gBMe3wR3ioyF37lrvBXd2i+ZGOTxVOgoY5ZY7oicc1Fc7q60TpkHaB+zbfEeS/OkCcOMHi3Yu+RpQ4TtUpObSo5fZpK2tLZsiyltlcqKot7MO5SPE7GEueica567ZWN3Vd72d3pXcp4ZhOm6tH4D/DekGo4Gv21xQ7YRzynYUG9v/nIPYEg30afzC5nkwvzIKbjP19FtamDd7Io+E5kZMoHzwY2b9M9dOBzzxSApqcOfK4sbatW3sCvikRs6E7Et9yWK8lH/siIUsJJfLGnnSCBOZ3a+Bt4KKpzOEzHECqUCBY776kmGpoApJGT1wayR6byDjeRgR9pCuzaysBtrrHm+0jpU1YmTF+tJVYEPSrdtPauXVbEkCL5L+8SuDe8tpd1nojgyIO/cLJeu7G2jKwUPVWesUZQcHt59xuO6PQd0BkwqJcCajBuYESbQKvMvbayk4XXrqVZ/BmxoEq3OSbavkqmCD/YHfZVS0qYDG909m+TrKSsU2VQHOrl9D62TnvYGnK+REbnWmFGJsyzWf+mPPQ10hnwkXon9fXRzaNdPLoqyAYsfJo9hGkSo3+HBZCkYCWutYC3siLtq9coXM0oAoXlatahok7zDGubDBkJB9VRILKzJoy2Ir1Ga1QxVIiKquswY57GHFPGAI625EGxNkuIWZYwwK+Cg8umB4czHiF9V+9AQS1djGwvaBSmYE+8WxXCA2Y+USJUs8tXbTpvT+nO4MAWmnOjVZXd+2iRVuXqqSU7iy5CmcAZjllgURYiOn4oTOFPvEV83+0tUcBtjgShu2qxwAWjZQW081ErtEYHbbzlXwNQG4mEdNIhdxQ5Aox1m70WO3YcuzR1gvHHuY/ABkPqXZv7vmAUvNdcVxHnBXqCvH03oa5UGmfXFnZLUhPgFjZhVhu/3V5ksa0TtJ9coxzVPwRTEte54x53F4DfhQ0u3jMZeXR6dc/9T89s+ILX6zl1tCkqbOHj0e8sLZIsTHXP//+4vEaENSiBfbsWReHLoVXYZ++k9juIcRpu2QgC95jYE6xV3SsjftRnv1zYti32Svidg4N55oEufYhZtdoX2llgbEaQah7ZelddaOuRUp1ikd/IV64vmYnxIqxS2m2o9aYftsaVpTkjmnUyleqSZwI0qUWdTUAmXpT4S5EIrrsnNU+z3Yx7OZEJ6T5O2LF7qT5q9yDzGT5mgcws4MO1i3VCKXtSgFuWr/ucW9NhZOLN4T1XlUbuLiBcFKTYCVHlywIqiZ0w8M7RJKt2A9FkjUlF3bZFypmBuDJteMKLtnY2/kavEZAl01aBcVeuHfDUsFGQbyTPRupcfz0+1r6iCRt6yu5YFGYojGOkjblQRjY2TNtETIymNJMRaYE+RoIDr1Y4QyVZY9aaQytC7ktU5WLQV7IWnky4ozSBlXpqqPf4AIf3+Fg5LxCRzPFNLPN2miS38SiVFmtMty9VhTtgq5k01nVncw+eC2nvRzn7hYto3jX8IEaMzODvwui+7z6ZmQhYFiBrc2VWoi0LO28t1mbbWleW2lqOizDJ3G7DVufEDPbtobaYaIOZnuybzfER98M8ye7NATdf8p763Iv5Y7FmYehaIgd9A2/1WZBCDCjPTsbJz52Rt5h4c6q2ofeOdKGxBX3k3dryBcO2ZKi71JaIj77NubfBgTnFliNsTqN1ntb11x3RMO1OEGlsl02S++wVjK4kKYbSeEFGDT6CQplWJWzHIMYbxDpEfCAt1iewbJn5tiCYaf3lZLTPuGpD1W6kSQxUfqZvatmiudMzgOhSUORtKYtZIHdQlcJvJUz3ctV/HADs/v900MN6d0O+SLZUwbi7X+aXs0CkI8liyxuMvvyfBqPhodi93O0g2KcpmxLl+2DE754zDzjJjO8tqAPIPNmX+o26q2E3ycAW0GEeZqUr8t+2tx1arfCsEdyzf9Rs0xELlSpP8+t+/iJMUv6uE7QOsy1iT1a5awDMPjsG4ezTm7jvZ0+7OX5fz+bDUs/YPMn2f846D0mTuj6bgkyPn43fJMbPJmFJmw+kIPOWsdM1bvYSyKj6VB/r9eGeyrZ7o9Yaek+/4sCX6jklep9Mvef/2V3FncLbHuNWd2sH4ztabNZTe9//5/ZS+v6ThVVVXRU9JwqZOZ0ubscDuhVjJwlR7QJzt+UDzZGGTN0CxmjNyAqjfZ0mjK34aFo4HRKd69EbDvoQkO/xWaCzJnEFjyn+mpOClnJCYQwGIaT8D/a402Y=', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('identifiers', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('kvm-helper', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('lib-finder', Buffer.from('eJztVltv2zYUfjZ/xalQlFLryEneGsMb3DTFhAUOEKcNCtsYaImyicikRlK+IPF/36Ek3+JkA9rtbX6wrMNz+Xi+j4duvSeXKl9pMZlaOD89+wiRtDyDS6VzpZkVShJyLWIuDU+gkAnXYKccujmL8VGvNOEb1wZ94Tw8Bd85ePWSF7TJShUwYyuQykJhOCYQBlKRceDLmOcWhIRYzfJMMBlzWAg7LYvUKULyvU6gxpahL0PvHN/SfS9glhDAz9Ta/KLVWiwWIStRhkpPWlnlZVrX0eVVr391gkgJ+Sozbgxo/mchNG5wvAKWI46YjRFdxhagNLCJ5rhmlcO50MIKOWmCUaldMM1JIozVYlzYgwZtUOFO9x2wRUyC1+1D1PfgU7cf9ZvkPrr77ebrHdx3b2+7vbvoqg83t3B50/sc3UU3PXz7At3ed/g96n1uAsf2YBG+zLXDjgCFax1PQtLn/KB4qiowJuexSEWMO5KTgk04TNSca4kbgZzrmTCOPIPQEpKJmbAl8eZ4OyF53yIkLWTsHJBDmfiSzXhAHknDIHHx1M+1ihFYmGfMIoBZQBq42IgZAqIptnJsEnqBlsacaWy9hQ4MRu2NIZ6KLEFTzYlPS8MfdVYahHzJ4y8oHp+2xkK2zJQ2YUDxMQrKJKV/aGyiCosPjbkoPV5R0qcJswyjt/vx4wAeS3mWgR86EIdW9ZE9OfGDNqyfVRAydHrgvpc/TFAdqQIPPoDrCD48eALMQodDSd33E0UDWzwAxSKsY5A06789bYJtwtDrT5lT4LUYG8DNzkXCk4shHh8Qqc86nXMHrYqxg/NREzIxdnGVT44QrTMNzkaIE9Z0W/yJ1hDq4o8uYV38rIl9Ni5NaBQm+uXMVamSvT2rEg0lXwo7lN7+5hdM2Cs0+0F7x6TBVj/vfojNm/lBWBXEZLSKQGX4Lkq4Q4WhgTM6nTQaCO8NWgZihAmYtuYeFe/XTaUIlAYOZawknsSCI8oyzGWbI4JH53kBVYZ1Wazx06L6G1X9a7J6QVd0q6uTDGWzlZYjE6dSXtrm4Z7VUTyke/pCiq16aILXqrWEbwM26nS8w1jviPnhlnp6APAZ9415mKm4nBiv81954mEP88JM/XllKIlDY6Glj4/KONacPeAvN8uroZEhzUs3MqD+VCHgb+mcKSms0ieuVcjmhFs8RxG+VNMpaO9iN+nXZL03yabMfBKS6ZWP9Ltp5lxFCkfTDN50NoDg3Tt4cXkz5FxHN1BTlhnuuC4z//ygK7vzsiaPln5UkweJdrNugdcPx3vNjToEVk+6erbUCjp/Njh2qfbVs2lFdQm8Ip2ypfvbQldZZFll2UnByWd9eDf9t5Q6EP8z+oOMeh78+ur6xR7B/0w5mamkyDh2F/+yWncJOe7bz8zh9oijw/b3kddONnWejd9f3QuAIw==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('linux-acpi', Buffer.from('eJx9VcFu4zYQvfMrpr5IWmil1HuLkYPjuKjQhV1ESReL7WJBSyOZjUyqJBXbMPzvHUqyIyPe8mJJfHzz5s0MHX9gM1XvtSjXFsY34xtIpMUKZkrXSnMrlGTss8hQGsyhkTlqsGuEac0z+ul3QvgLtSEsjKMb8B1g1G+NggnbqwY2fA9SWWgMEoEwUIgKAXcZ1haEhExt6kpwmSFshV23QXqKiH3tCdTKcsJyQtf0VgxRwC1jQGttbX0bx9vtNuKtykjpMq46lIk/J7P5Ip1/JKWMPcsKjQGN/zZCU4KrPfCadGR8ReoqvgWlgZcaac8qp3OrhRWyDMGowm65RpYLY7VYNfbCoJMqynQIIIu4hNE0hSQdwf00TdKQfUmefl8+P8GX6ePjdPGUzFNYPsJsuXhInpLlgt5+g+niK/yRLB5CQLKHguCu1k47CRTOOswjliJeBC9UJ8bUmIlCZJSRLBteIpTqFbWkRKBGvRHGFc+QtJxVYiNsW3jzPp2IfYgZY0UjM4eASshm94NntfADdmjtd8WNfixX/2Bmkwe4A68FfXQgb9JCert9D19RWuMF0dw9zCmwRR1lvKp8RxOC1Q0G7Rm3okwjt9iCfa8lDDrGLlyUYyEk/qkVJWX3PcfINDX1Mrk/CuEAr7xq8PZNQ+Hi445qZNK9zHwvfuU61o2MXYA8Mip7QesFcOxjiaIljs60ncDDWWbnQEYlkZbyP0eSjqbPYaakxNZD/wA1t+tb+EngEDZoec4tv72wEo4hnOvgv5n0puOshYJ4jsAbnsjWjXwJLsCXR90iRbCqSIiZXN1rVk1RUIvcgWyq6jrGqhdqHYK0ESOrUpoGWfpBZKhtqZB/y1MZh0sUdJG0R6MKZUlXwt0d/BpQBducGmnWorB9GhM4/h9BjfjiB/ALNaPnGN5k37cPUaHV5gxWtR9cZcSKZuoAQ9w1mJs632Uu3IXRoYN3qPdmu9WZTcK6Y9/E95NLcM0kt1o7NNoIN+I0Fq7RJd9Qn3eE326+0zDta/owzLjfHNOmt8YddSc1Z/5MfwGfxvdzPwhP03Ll0KefHToPynBdujREDJ+Hk+NScj7Qpw5wZEfGNipvKqR5daPnfJK4vbiFJv8BYJoQOQ==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('linux-cpuflags', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('linux-dbus', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('linux-gnome-helpers', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('linux-pathfix', Buffer.from('eJytVN9P2zAQfvdfcaqQktAuKbyNLg9dKSLa1CJShhBFk5teW4vUzmyHpGL87zunPwaDxzlSLN99vvu+u0uiYzZQxUaL5crCaffkMyTSYg4DpQuluRVKMvZdZCgNzqGUc9RgVwj9gme07Twd+IHaEBZOwy74DtDauVpBj21UCWu+AakslAYpgDCwEDkC1hkWFoSETK2LXHCZIVTCrpokuxAhu9sFUDPLCcsJXdBp8RoF3DIGtFbWFmdRVFVVyBuWodLLKN+iTPQ9GQxH6fATMWXsRuZoDGj8VQpNAmcb4AXxyPiM2OW8AqWBLzWSzyrHs9LCCrnsgFELW3GNbC6M1WJW2jcF2rMipa8BVCIuodVPIUlb8LWfJmmH3SaTy/HNBG7719f90SQZpjC+hsF4dJ5MkvGIThfQH93Bt2R03gGk8lASrAvtuBNB4UqH85CliG+SL9SWjCkwEwuRkSK5LPkSYameUEsSAgXqtTCueYaozVku1sI2jTfv5YTsOGJsUcrMAYCKmz1ecbvyA/bcFF8swC+0yohZWOTcEoM1xDF4uZBl7QUNaAt164lrCiLyOcT7JvheY/i5i+IFIdaYXdC0+F40EzIyK68D9x5tDzRb+0jNpdBYIqxp0xTQ83pvzUr63pxbTvcPEvwsgOdmIptb7Riy0KqUGiaXftCDl49yqNJ+lMOZ/1sOIUM3a6Qas5WCo6v+5BJ+A68eYeo9wwZN3O0Bjw313vpH3Q7MOtA6o+/Ntd2v45Ne/SXmvXa7dtnFwp/d1w9x3IoMVbHlbC7GCaWnpyAu1hnoOPWmEmthp9J7R6ziwg7JR7TZwdU0nWuD9O/w/y1SSDLXfhC4KegGhzt/Z8Ct/cgYtCiffM+JpQruzWS739oeoA3eWSPhNbkXtn2/MLZW8zJHGhr6f1lDLToMKTFmfwBvrI8c', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('mac-powerutil', Buffer.from('eJztVsFu00AQve9XjHKxA4lT9UjEIbRBWKBEqgtVRVG1WU/iBXvX7I7rRlX/nbHjpgktiAMFCeGDLc8+z7x5+2bl0TNxZMu106uM4PDg8ABiQ5jDkXWldZK0NUK80wqNxxQqk6IDyhAmpVT86FYG8AGdZywcRgcQNoBet9Trj8XaVlDINRhLUHnkBNrDUucIeK2wJNAGlC3KXEujEGpNWVukSxGJ8y6BXZBkrGR0yW/LXRRIEgL4yojKF6NRXdeRbFlG1q1G+QblR+/io+ksmQ6ZqRDvTY7eg8OvlXbc4GINsmQeSi6YXS5rsA7kyiGvkW141k6TNqsBeLukWjoUqfbk9KKiPYHuWHGnuwCWSBroTRKIkx68miRxMhBn8emb+ftTOJucnExmp/E0gfkJHM1nx/FpPJ/x22uYzM7hbTw7HgCyPFwEr0vXcGeCupEO00gkiHvFl3ZDxpeo9FIr7sisKrlCWNkrdIYbgRJdoX2zeZ6ppSLXhaZ24/3DdiLxbCTEsjKqAUBpa3QV6Tzsi5tW/GZro8v54jMqio/hJQSFVMMtLhiLe5jPEUuGbNO1AU7VIDbpmutKOlCZztPxNuTZIiqDsHRWsQZRmUviXov+FnH/eXMpyWIEqXS1NsGLvaV2ucnORDobhEEbuOyyB/0Ir1G9Zr+GwWihzchnwQA+Bvz41B8/ni3ylNqK+OEaEYLxftiakOmQ5Dzb7kOVVeZLH246dfjL5y+hDUZkE7aQWYX9Mdz+rCY691jNJvxkNbWJmqlgdayXXjnNEz1EuAj4IMnv5qkt10vWnrCA6RUa8r1mpNo9vwguDF5rujDBDwvVUtOUMeEjiIVD+WU/nOJSVjk93GzKnK0hDDqztYdSM0BYMKfNhLbn052nHmP0Xb1bcX9vdeTBJOlo19td6Nfd/d/cD2r+XXP7rOL+agNDx6ap/6RXt+Z5ErduG9s9irvY/9P4XzBs9qcNe2+f3+nYWyEKm1Y5sgX475Q8C2uw3v0NGX8DieYupA==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('message-box', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('monitor-border', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('monitor-info', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('power-monitor', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('process-manager', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('promise', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('proxy-helper', Buffer.from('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', 'base64'), '2026-12-04T13:44:07.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('service-host', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('task-scheduler', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('toaster', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('update-helper', Buffer.from('eJytVU1z2zYQveNXbHwhlSqU66M1OaiOM+U0I3csO5600/FA5JKCSwEoAEZRPfrvWRCURCp0k0NxIYD9evt2F5y8ZldKb40oVw4uzi/OIZUOK7hSRivDnVCSsQ8iQ2kxh1rmaMCtEGaaZ/RpJWP4iMaSLlwk5xB7hbNWdDaasq2qYc23IJWD2iI5EBYKUSHglwy1AyEhU2tdCS4zhI1wqyZI6yJhn1oHauk46XLS1nQqulrAHWNAa+WcvpxMNptNwhuUiTLlpApadvIhvbqeL67fEFLG7mWF1oLBf2phKMHlFrgmHBlfErqKb0AZ4KVBkjnlcW6McEKWY7CqcBtukOXCOiOWtesRtEdFmXYViCIu4Wy2gHRxBr/MFulizB7Su19v7u/gYXZ7O5vfpdcLuLmFq5v5u/QuvZnT6T3M5p/gt3T+bgxI9FAQ/KKNx04AhacO84QtEHvBCxXAWI2ZKERGGcmy5iVCqT6jkZQIaDRrYX3xLEHLWSXWwjWFt9+mk7DXE8Y+cwPaKDJDeLsnL47aq4gqzopaZt4HWMeNi2udc4e/c7caseemSt6HQUf2Ejd7b/HBLKbcxqTwNILnpl+SR7ppotnp4eKpuXiawo5ieq+igPjVAdC/Qr8xyCmHaJQI+4fQXSDeMyFoHMejqd/Xpons6LRr/LVyng+k2/PuN13n00HzhKiUxyQfg8EKKypCTP405qPGMHC050n/zyztmQoREz+JNqlQljR3r97Cz6OD1hGHX7rxFkf3kpoPM9/PmaLnQjrrR4PcNVMddcL41YbJKkXYO7LdYYeVxRdiOrPtnfvSgCpH67qVKSxVJCPeHT7QuOLC0X7dKQ/8BNFjLQOwaEzkFRUv7SVEm2XUo6mP06+Mu2wFMY6+A+ulrE/IxAHRvhP1fwIJeSe+KSh5PR0SBhAkDptBHSXjqEFJRBw769BRJ3mESx/0MDinfLUWJbqW+G6f/Xn+1yjRQmMcwg/2wykBu0D2yfjEp7PS7ZV+QfqtUctKyL8XW5l9O7LDFv5/857gn9ic9tEPehuM3/c1SEvTet3OO03SDfdUoPMFokMZo1zJw+Du6Q7xjnxj58lsojSlZ8cQ7ePJdoytVV5XmNBDoYzzT9Jz+BVchg/spuwrTiqBbg==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('user-sessions', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('util-agentlog', Buffer.from('eJy1WG1v2zgS/q5fMS2KtVQ7sh0cDjin2cKXpFjj0qSI0ysWdlrQMmVzV28nUbVzRf77zZCUrDfX2A8XtHEsDR8+M/NwOOTwrXUVJ8+p2GwlnI/OxzCLJA/gKk6TOGVSxJFl3QqPRxlfQx6teQpyy2GaMA8/zJsB/JunGdrCuTsCmwxem1evnQvrOc4hZM8QxRLyjCOAyMAXAQe+93giQUTgxWESCBZ5HHZCbtUkBsK1fjcA8UoytGVoneA3v2oFTFoW4M9WymQyHO52O5cplm6cboaBtsqGt7Orm7v5zRkytazPUcCzDFL+n1yk6ODqGViCPDy2QnYB20GcAtukHN/JmHjuUiFFtBlAFvtyx1JurUUmU7HKZS1ABSv0tGqAIWIRvJ7OYTZ/Df+czmfzgfVl9vjb/edH+DJ9eJjePc5u5nD/AFf3d9ezx9n9HX77ANO73+Ffs7vrAXAMD07C90lK3JGgoNDxtWvNOa9N7seaTJZwT/jCQ4+iTc42HDbxd55G6AgkPA1FRsnLkNraCkQopEp81nbHtd4OLcsaDoH+P1Ie8R+DLQ8QB8J4nQd62oShIBAeIYFHechJTPj9I8+2MN3wSEIQb/AVhoZniEaoJaifRx5RUDCcZiiMnwcKkv4nebbFdxxzrO3WBytMFeaLmGOQ8kAiRJqyZ5qjjn0rIm6rIY71QwsISXwmPeHQDd9T3pWlQisnUJbfGUaHZxIu9UM3ZNLb2sOvy4X79uPyaYjiJzvh46JQdpcQ5UHgqKc/1O/uGX1BTuJSiNbxLgMvZRi2w8T00zUxztuHy1/B7U8Wo7N/PPUPHGo8XlV51LkYPl/MzFdq5pvazIXraglfKiKL0ZOb5SsSerSxx05ByH7/Chk5bt9+fzlxqlwKkAATUAE5jJs42gUcuXx60znWjzpHLhd6QoyEGlYbRzFQxIsYwA9VkFwjFDfh/E/bcX2EJjuCRq9C27mAlxaSYn8CKUAkskOkLgh04hQVctOPGuMPf/Eg48czeR/R7Pl+oGpvRWNrLmntowNIg1U1hvU1okqbQfYcruIAV5Mf13A7Vb9Yusvhk9tf2ksHlovRnhLIzvzp2QdS4ptmCo/Lse2IceaWPDGinEvm/al3iyg2TLPWIMO0UyV1hkeEdpppN9tyXEdGs31ZCo7knCxg0RJM6VXnEDePsq3wpW287fCkDlf/VtNRt1OYgoaKSC66YO1VhVS5mV3TTqdkdywhrYLZ/1ZJxo/x3186FKNjqtx7dflXEtGQzuy6O6rHtPLNaXD7iVYUUEd6tgfk02lpLuKu7YGi3bUxHAsy+vEVK+Jy2C+3h44leTS4J9dje5PQiEeWwMkVcHQBdFqf0H4dpaOIplzmaaQH6ad1NVyUzcEn1Q3EuVQZkCJEAxYmZUewXptR1R1xoJ8EPNpgvTobG3pk76H5eu1m2MRJuwe9yiua31uMn4qXk16lo/AW508UxN6njz0VRGSJ9qpZwS7eVlGAPozPL3QW1PtLOP9bxXqEAS701vINPcuoW2RGbUz1bVtM9sFZxLhmkrtqWuSEqH3oPfbwt3T/iEWkWFd8CrNNqcxDgCrRcYr9thxCM+IYHFkpGK1qUe221IhX3d2WQaOPRtsyKB8WeYJxRUeaObE4jKEBhXUfzuvctY7KstqiUHeo2asp7OZKrK/CLkYNDo0pCe2iIX+TftWNxQSI6pjARya3rh/EcWqvYQjj0WjkDCCcqElfjoQahyKEW8T3oiKtqy3H7ZrOBh+wrRreqsYjApQUT+loUuuszdqrBqgsWrC09R8D0+M6rT77SOaJWkjdGH02xHfIejt+ZO+3N4avuq3VLJBErbLTmOBUY9t25U0VxwSvXu/w1GMjONJ76T4z7UQQAPO8PMwDXJm0b+BBds0kbSBsDX4ah2o5qzY4e84kD82pSuKfiSTI2qnHnNJ0r45nZPqsHaUI9zbefKNJ7FXu+zyl41SpKrSncq7fuDKe67hX00Y+6vd4jqvKyYytG/T182J3KIzUZ1Esl1G1lApTwEmAttCVT8A73cJn1QUPF9Dvi6Z2ytOi67EgUHwHer6FeHJq+SoOBiUqFt3xX8CrbV51v6sL+Gh1aQ7RqE0/S439VEZaESQHpR1SQ+MIby4X9O1JL8Gq0SMw0pPeU+nGQ52+6camcehvKuhmbxNCVTwIojsBvRZMgTh4SzaUe3OJY/f8rOe4HgJK/oCoqDXOQg17COuRmOpXxZ0Bgcrqixh3M9J4b1CTPB4NG6NDbjfO3d3qrqJoIaAKDqYI3CZaaVposjD+zqdBcCtwHWMpzQzDqq8dsvFUOfpvVZVGvSZpNn6eqjH/R3G40PNSgQdUwXpINoKVLkVRHq542jBWLTFHhwbqvu7QkxV3hHGwpm1BH24L4y792cWkA2jqMF79wT0jiqpWiz4W3oOdpLGHPZPL99z7RPunKUX0AEWp26EeNWU9F/njXxOoCLMu90NtfE54TA2f4eaork/vXb1mXan24PVmQbVrelSjaStw6x1D8RiNq72AQTAdQbOXaGmrzqPWcBz3TWe55Rv2RCWpd3r+4/ceD1pf6taOYfL3+31ZeaqmOuAmu25GF8V28a2slvZh4l+h/tbBxDfsJ2XsnM4A/fzCxhAvtb1lEpcISp/v1G0sLgb0pZVaUc9ec59rUPzll+IJbl+uhHeXJWe9/WFxejkZJ9Fy7+imVBte2y5bBUdfI+OaSeJULThdJyfFwtPF92Y/OaxEwvof3RQBxg==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('util-descriptors', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('util-dns', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('util-language', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('util-pathHelper', Buffer.from('eJytVU1v20YQve+vmPoQSqlC2WpPMYRClV2EqCEVllMhQC4rckhtTe6yu8vQQpD/3pnlR5Q0ReGigkFDu8M37828Gc1firWpT1YVRw+Ly8UlJNpjCWtja2OlV0YLcadS1A4zaHSGFvwRYVXLlP71NzP4Ha2jWFjElzDhgIv+6mJ6LU6mgUqeQBsPjUMCUA5yVSLgU4q1B6UhNVVdKqlThFb5Y0jSQ8TiXQ9gDl5SrKTomr7l51EgvRBAn6P39ev5vG3bWAaWsbHFvOyi3PwuWd9udreviKkQb3WJzoHFPxtlSeDhBLImHqk8ELtStmAsyMIi3XnDPFurvNLFDJzJfSstikw5b9Wh8V8UaGBFSs8DqERSw8VqB8nuAn5e7ZLdTOyThzfbtw+wX93frzYPye0Otvew3m5ukodku6Fvv8Bq8w5+TTY3M0AqDyXBp9oydyKouHSYxWKH+EXy3HRkXI2pylVKinTRyAKhMB/QahICNdpKOW6eI2qZKFWlfGi8+7ucWLycCzGf0x+8wZLehcpkTUkOoPJU8hGhltS92pqUyDF+SkBUANQeDtgiaqhL6YlZ5WJG6tHWFqVHotABcMW4yk3AkIMCqmC4nvDzajoLLtKywu5kQSekAdojhhoRp85vCOvGWuawN/aRIW+o36k39gQTClnvb6ZMJG90ytKDlN8IsUs0C1kXTKcL/RicpvLhZfhuCbopS3jxYozhiC6OPyQxyfs7NsUoqMO+4jNVaGP5hDUoT4NAiEpT8WQ2Ckl7IX2JIwdtLykbJInzrHuMLPebI6gennvEOCXKnAxScodpknqdnJn6Q1Oowlhy5IDfBY/YHyQX+JFsAcuBTZy22WQaO/KjnwxnQ79huYSoVfqHRQQ/QfT+fQSvIZpHtCEGzA4vrk09+cZp4/p+PDdBBzi9hhGyq/lygP6DyvNcvp/EaILgjth5ab3b03hOojiafsMBX/XCNQfnlafFADE+nS2+z27HJ5qcsFmpGSHNiDckvoq9uTMt2rV0SMVHnQ0kCJR4wMdRbl89zsvzNbns3RfTFBWU/BX8SFX69FWZvu9eXAy6+Ymlw38V6IeFQM6yWNHOCfK8laoMjsWwbdB2xqPVizobZo0i+WdB06LyIGkS+NXxDQcHmT6GJHS83X3ecSHE/6NR/4t/nmvQxdnd/+I0flr0jdXD6rsW5L9u91Kb6bfas7phbV0LIf4C0Zl7+Q==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('util-service-check', Buffer.from('eJy1V21v2zYQ/q5fccsXy50rp9m3FhnguSlqtEm62l0Q1MVAS2eZq0xqJBXHKPrfd0dJtmQ7ToathGGb4vHe+NxzVP9ZMNT52sh04eDs9OwURsphBkNtcm2Ek1oFwXsZo7KYQKESNOAWCINcxPRTrfTgDzSWZOEsOoWQBU6qpZPuq2CtC1iKNSjtoLBICqSFucwQ8D7G3IFUEOtlnkmhYoSVdAtvpFIRBbeVAj1zgmQFSec0mzelQLggABoL5/KX/f5qtYqE9zLSJu1npZTtvx8NL67GF8/J0yD4pDK0Fgz+XUhDAc7WIHLyIxYz8i4TK9AGRGqQ1pxmP1dGOqnSHlg9dythMEikdUbOCtdKUO0VRdoUoBQJBSeDMYzGJ/DbYDwa94Kb0eTt9acJ3Aw+fhxcTUYXY7j+CMPrq9ejyej6imZvYHB1C+9GV697gJQeMoL3uWHfyUHJqcMkCsaILeNzXTpjc4zlXMYUkUoLkSKk+g6NokAgR7OUlg/PkmtJkMmldP7g7X44UfCsHwRBv08fmPAx0kfQialErywsMMv9BuHoWZaBM2vOW4KOrajSO4vmjtSBEsuti3FhDCqXrcEUyjtWibGxyuANqzToCqP8Hq+gQsGD+0HOQTqIKe0z3HqS9EAVpE5zMlfSejvzQsUcOQf0Z7V/uMD4a9gNvnlw3QkD9tXmr8EUzmv4hB3a9pwe8XmvO92tWC7cYju7E1mB1u9Lo98LNOt3uA558vbdxW30XsciuyTgkpc96Iyv30wIGBfT6XWOCsa6MDGycq+PnC5/6DQQLtEuBimlocy+0mYpMkqJSBI6pdozIAH6lopOhlMnZgSG7So726NqIgHraLvHAji5xNqi/6W0hmUkkS1mX3Ftu/55mScefLQhByy5cA7JtuV5kAOteXu1EXH7EdxQGIb4RBVLZNqi8xeMvyop4LNiIaMQqQpliZ9NyD4DPYY/xHzcGwo6ZKoGe42vpVBUUYZxbtHDjXV/GL2mFUfq7GbehirkRsdUwU+J0DZRVhl+XhnudKPqX5SiG5eLO0fzWX6p4Ngcch7aSNpLDLvdvcX9zD/gW5UWzwabmiPusMyRsEJfeo2qJdYqMrcfdqVnOw5K2CjOtCWP98PhUdl5Uvjf955gZveP/HAijvjR1tuexQwJCO+7R1C+3VH++16XOnxSvi8R0uYEQippjzCGc5M0+jVl9JuMUdHPv6Ke2/Hk4nI6HZaAHWriDZ2N0U2nFcxszXKPs0EDOWW9xrrIEtVxe7G0SnNF9Iw7dbwlNivuKByp5vzA8xSVctGmrl7Trkdkx3ADZI6gTP5VWLfhDdywxk6V25Idqn5G9VZ4+zNDXZ2JjjHvmrE2WfBHkCBlsBVGpvVXJm32He/Rs7hnYKTj3MaXbNrqrkq/4f8DxnTagZ9hrwxp82hJXPWBrHV2audApYT3RyvFy5FxqQo8pquKjX8iS3clF3YiStKuA8SHXiRDlbrFry8eM12p9Zs+n36heA+qLVWXYhHh0jh7Q/0l7Jx0ul341vaumPFlUaXhi+6rAwxVuQjn53X7YIsxp/O/U/ho3ryfdewWSM1Otnl4uJ31uMCoiMpGWre+bXOkuxhfG+lmyfflh9rAwce7dXE8Th4/pm/W42j/fNw57+DxdlaPI23NH5wr7+H+mH56UNM+nJ7oxuGNZYUiHo79cNz7mh7qlnXv4+86fL6xlxHv9Q/fNPxbbE1w1DYt3ePIxbpScmoI3Cnqy3ws6B2JL+2/nHVebgwvdVJkSGVFL8COAbT7MrDN0cygqKYJzgVda46o2bxchFz0OyF939VJ3v8DfZxReA==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('wget', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-authenticode-opus', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-bcd', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-certstore', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-com', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-console', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-dispatcher', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-firewall', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-message-pump', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-registry', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-systray', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-tasks', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-utils', Buffer.from('eJzVVltvIjcUfvevOMoLsJ0MafJSJUItSVhltFvYBtIoWlaVmTkMbjz21PZARlH+e4/NkAQBu2+VaiEx9pzLd75z8XQ/sCtd1kbkCwenJ6enkCiHEq60KbXhTmjFfuOVW2gDl6bmCm41MvZZpKgsZlCpDA24BUK/5Cn9NW8i+BONJW04jU+g7QWOmldHnQtW6woKXoPSDiqLZEBYmAuJgE8plg6EglQXpRRcpQgr4RbBSWMiZg+NAT1znGQ5SZe0m7+XAu4YA1oL58rzbne1WsU8oIy1ybtyLWW7n5OrwXA8OCakjN0pidaCwX8qYSjAWQ28JBwpnxE6yVdATPDcIL1z2uNcGeGEyiOweu5W3CDLhHVGzCq3RdAGFUX6XoAoIlaP+mNIxkdw2R8n44jdJ5Ob0d0E7vu3t/3hJBmMYXQLV6PhdTJJRkPafYT+8AE+JcPrCJDoISf4VBqPnQAKTx1mMRsjbjmf6zUYW2Iq5iKliFRe8Rwh10s0igKBEk0hrE+eJWgZk6IQLpSC3Q0nZh+6jHW79KM0qePKCWmhNHopMrSwQEnmYF6pdG3AA7gXKtMrC18kd7QvrNdfckOs59DbcN9ueXt05MmqW1Q1bGPGewqO2h32HFLsCyj+azT7G1OXXJOR1iuY1sWbhOP28ZIc9cKRX8+vT34Rju0tTEJlvvmVElD5WuhSEkNNBDpr67AAb35G5qlh9ILif1XkUrj6e568xg1pnL/52hy1nRVZBEsuK+xsKW1j98uTmOnCt8Q7HqnDzDFVekhpqxPn6K6DUDDdudhrxiv9wMgdHSle4PfMPGIdrORx1UhPtNf7hHX7ucF63vxHwen52vXLHoNi3g409HqqkrKz836XkCaLf1Ro6pCpq8oYVA7GVNG4VzwU4rIBHRQ9Vr+5+TR4iD14G4W4foLWdDoefZxQmw6m099FarQfAtNpU+HTaeOuGYbT6eCplNqgIT1XpY+3VK72rBVBa4zOTxHb2hO2XwZdZRS0zfLrL9+g14OzPYIvOyco7W6UB2kiEOty9uRENNxowvn9pgn/T3yteVq3DfHVA2fo4Vc4g3M4PcRxHt/TNMf/NICIsPrhdiAniaKB7ofuZnSnCxrZNFp9bvgj3ZjzORmNYIVQVNZRFJQ+s04kNt7B0iCW8cH8lSKz75ud5ndKrX5ccEV3g1m3+5f14eCp3drYjfEJD2WAmtWbjSWqnK5vysDPux3r1/5ybMLf3BVh8vqRWNBNlHIp69dAX4MUc/AfFo9eVLiDVpvgYi8XIH49+XYght2G8mvTi+FK2RrTnR825dvu5YK9MMYKnVUSiUj63nI+CQpX7+63i38BJNPYpA==', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('win-wmi', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('zip-reader', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	duk_peval_string_noresult(ctx, "addCompressedModule('zip-writer', Buffer.from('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', 'base64'), '2026-12-01T08:18:50.000+00:00');");
	char *_notifybardesktop = ILibMemory_Allocate(28377, 0, NULL, NULL);
	memcpy_s(_notifybardesktop + 0, 28376, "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", 16000);
	memcpy_s(_notifybardesktop + 16000, 12376, "UwDGEpQuKyJLKaDIXS701FhTpOPhFO5yAMGhG5lRO4hh5H2uYycMlWFR9ZQAz2xBJZe9gbvj9FuGA/xy2sF5byZSZvdC7DTScyq+55539uzTQu86lOZfA04jgAM2NULnra9CeHy8SOZpccqlpVqWqAj/JlbS+oYJQv3EkBNvivg4t/D8XBn8vMr1805BJL04T01NI5/PHGEnuU4OPCvHJwnqPCB7/Q2kODdF6qQDivRc26cl4sJp1urtdoHzEGLT5aoXEEVyEOC5SWdygEfeOj28nXRoH+EuqBbjVJAc3wTHKUuzievqBtbkTjh8B7X8cmURebiqWVGsLMz7cTob5Vuiq5tbU/Ro30Adv+V5KbipcOI7X3KxA4fdmD8dF5G47nMlPqCTdUGgAYFYgp6MZjDqLkRaqaWDA+BbbbNEXLdi3xJi65eXHX69SWVM6nqbE16JFFb98DvqFuy7KXCgOvNZ2zRaGGW3nRF4htsEES+Y7g3dkFdhEsQxqdqFUgBnaBFsiNcWTRFpCQB+Ovube5XTGK4AgNNYGKCYzIwtIx6DddE4lfv8eULiDaBK3ISdsWC0RGk93MpGcV/y/fCJq1rUtknch0u1RQd2MisJopNQ1GTqhwKM14N4e8gawlqqOjUE04N6xAwt0uFjEFkZZPLqaT5ENuDeOUniAfKSffrKg624J0JcRZneKk+5QmSXCfg+DTUgP4AmicQQcGBV2gOANXxU9VHCqxFvKwtCKexTGixhicjLe1GfUoOmpLQAFXeDIoUnVU4gHd+tURCTPNjXm6B7Pu8AMcxJYlY4Cl40SFFLTwKcUJpqoE5hg0BeiqXA9zEDR+4CnK6e8fa6LsVjpD5XmFR+Oc5cr9RXwq2kHF6ZV+Xkg1gbdiJoKkgv4nMlNAT16XggxjNAVe+ilfBLv8EUpQSzlgCp5+qqD/SCBGvCZr/UipDa0Gtm7XNHnmFMVrgaUsPF368gj49nn/Tautu3zA1VeawJJAjtOhRZaGBKvfNfB2Oazo6LGZA//LDlebjOGJ0RPj9GPGXjKxwSjDLBl+XlPUuGvRRwwtS34K2PS3N5pQDcSTAnQJpZTmtn4Zev3Ok2e/SZfTPlTw2OgUR48m8Dz8WA2iV1SnhcnGt/BixZ5WZrnO0HC72AhszmLjNGiq9NhAA1quYkJEKRA5eArkk1oGdPQ3nvu5vd1/6dMH0BagBgSbi09gCZzqvrP5uTfpWEudNVqxoodHCvCuQLjt/cIJrRtA71ugK1oCZlTwwbn5P6awiYAp6QrPlKpSQaRAIXQZ6bEn8k1UfHpjK5eb31UI9Gdu9R6gXpncvy4/6yx5xM2alvPzyoC6s+nVrZ19TTeviIQnBWpX2unBM4WXLEavjoVqxX7O4CjajSj5v1+ToJKJTQrQBW06zuvwyyM7fRrUMEHOlNyoF8yT1JQs5rGHODlwMRYtwrdlRGSJj6Dp/Q7UqGRBhGYUTe1AS67cU8j03LdNVOxBYKj3Os3kcaYmDfjd/tvb1sM/EQx7ZSWEog3hV+CWfzc+3xlurxVA1K5oOznF4PoHGNt9e7nH9Fud7jvEgUAeePMdlSgZLVoIZ91+wsVcuL/tQNXZ0IQHrwDcbSHVRmOp8B5l4g6Bp+uK5YIRJe9hB6ba9d+PkEQQRlmTUcBmj7nb5BZ7BXyDYsSlAORu5WxMTEXU4TlZKnstTtbs3lKCVNcjNHTf2M1Wfg5h7+7SoR+cTuOJx1O3t6byhT7vlLPs1GtS9pTuIt8RgtfXK1pHsqb0f0vBqcwH1iYDWWcHGsb7gIPaHTNAJ1J+9nS4plbxMIB7CkbCNqjcJx2eRJ/vx5BtAZlbljQndO16F0DVMEeBtbdh/cyw1fcHq4Vgi1EafrCdktJExT7P2bFoEQPy/iU7kLD+rILo8FIS1Je9sC0G0sOIeKwGS15zO/yvY0rF0JcNeGIBj4mEY0haitxr3jdnVfmthR+UVuvBKm8eH1wm+DYdwLIq8Eh4Fs2UpESb2qF5FtiPhqnnRm3iWyGtn7G60s4mZ6ZBR5CB6Z46J4nlSlyfTBRV2L1yscD59FN0zUPGGKHspIGCfycumGD0dtzbG93fD38QR8LcUocLb3G+t4Ns2rhlAesEvkN7ZmJ9e8C2KkvNByLYDWeTygAxwm6/cEzwTY6YtnbquA0yUeiA9buZYC5cSLrH6uDWJTxkanWn4+o2CcwSkB8W19S8kXGsP6F4xbQ9LElC1MmUiKrvtc60IcamHNyeUltlVcN76aKAVXlrZ0Grj6BtUjd1z8AjmfcWPrOkcpg1iPe+FiqnHxWY5qZq70RWmDURBHy3XEYYY44BKjreFNAVA98gdTGBLd1DEN6b6z98x9lvE3xjf0q4BoBsmKx6UEeskDOLTbQqN+rrOaF5g4HiW0zNtCwYfpP0mGbXfvc21y8y8QE2+GcCDUCurtypUQo2ZgfcIVHVO5rmKQNMPu2MwGP703yzxAXoetOr0ZGRWBJkfcM+SwgpLcCuCrDGhVBbR0cgEog5cwqP7sAG2os3DbyegL6k/IrWRcV86DkDQ/nwsBpWkwuMvAsME+JHbhLBFDVjoXRNU7GEK+IE/hDhcvFI57JyA1bYt2u+4lFvBdMLduV5zy9fmzLofMu2s64MEmkqb/irPkmE3uwczXPnVo/PH4f9p70ibFcWQ/7/sVnv0wRS0091m9PRvGQEEVN+aqfh2EAQMufFA+uGbqv7+UfOCTo7p7ZjbiOXanC1vKTKVSqcyUlHrVOofwMDkHGz3WSrHb0XZbXzH1RKycL8XLHTRFpstpujQeUFN+XwT/K7WrNRp87rjMIbu9E1bBGX1bHDq9cDfcSidyU2QDiuLx0Ov3XuNTcZeYJQvjcEPTHqUt+GFZhes+xWLTdDode03V+SPbzoFrw4uiKAg59viixNUsm9puj0IHHSfhH1/eBGnaOpbB/krl5vnw6AnHMaux4251zOfD2cYiNluNt9XlXhVii5z8BrpfpMR9sfdyWA65ZE+TM9V2JraF6tDC5KItaq0YUL7d8jOlwoPOqxdXux0Dfl1b2AxTU1Wralo4/wi6FflxxylHz/Y0tYVWa1lWLD4mw/nl4HmTaJYWqXQh35YKlDQusSk+G1fr9DI1Wiz2C1CB4QU9gCn2qVMqxptkRxTlt2cY7wleqa36tcKSo9LlXL7SAbuVfOLqYNqL7U41G97Ku/1K3Y4bbKv6Eq5t+yS57i/LfP+toj6lp9vYa6WOIufHXLpWnWqpEr+litQ4m1PCfH67ShZi4SaS1RXV3u8f2/tMpfGkLPhSsVvp91eMNtVy0IZYjJ72stPOlmSll246z+5p8H1a7WFx9AY2/2t5/dRrgn2ssbFUpp+FMbpowwxPrkEYZkfQB4XxC9riulp15+DnMzQ5ix1zSlqUE523TC8XXnX4pfDKbvb1Z2VYGNGJeT8h93l+u6TTpadKa4OOqi7TbLu2fO2mMzNle5gmyGEnWc2/8ezb6KklcIlMOrbYZ2Mwh21n80KhkKwmsio4BcOxXNDQsZ75Pt7cTrlUJ7sAQa4/VzqHRrwpPI+feGHIH46DZGE7SqSn4Pv34izbIoupar1eB8PtZaNVFmG6Vqa51jKdD4eXS/Jpk6p3Cm/JXuuwALujnkw8JRsvu/Ci+xaLbYfb/OJ4PGZbse2+oE6HYGvSGRnZmY8r0JlUmRxXi7tyjS+P12+grxev6Z0UHr4wg02hzizYHNhfR5VJxEr9eL6w6i/XyzdGeOL3YAtBm+i0vK6v8mB3viReexqVSeZ36dxrE+yh1bBzYEe77DbH5rS9WurEm9L0cV9+Sc5E9imXQk5//5nvo63F3fW8ml/QNB1uPz1lYvlBe75hBCm7PxYb/eNy1uULC7Cqe12txG/IMplrcnsyzZdJKV8orJbPq84TmNhFcAqVp+mhUlUGr+UYuOW5DLiEdCdeeBZpRX5RqR25hCn7IIx3ebFT7Yw25GY80FLT9YDu7xvsYtHtypVDRhHSLT4jJ4ptkj3mNvHs/Gm/zgn5YzdHI5utO6i/PKa3lVxDaOyodYdSeaXyGgM9HJMZcTMedavL8WusvSTJ7LqHjsvyozf5WUyt5VJ2Pa4kWvUYLR9IdGRuCUxpzPbVY1Wi0LZPQd2lKuQbP51r4cKsvshM+WSt1ZvV+pQ6et7vWk/70aDbVw4HeLPij9nuYcl2G1WBXEscsFLr1NH208FzcjANk730bs3x/dch2CPP3SxVOZJSet5KvzDJDpVKiW8ynaZextVuXKWmqcSoX6jDLNCtVMvIn04V06S4o46lYiEWq1aaOUXdi+Vnbq6gmGZzS+b3PbYWLmsvtU53UH3LhtWjlt5tq+R0VU6Sw0dBS2hcocIuK6/KnOuXMqUDRRerVLlEq9VpkSpQUyGjipXKNEkNqOpoDT7VStmXyEZjl+lUOgz3UmaX9Lg2rq3yDbBS8/FHtd/YxYv1Xl6tbmNHvp7cJmO1fD4vrdrLJ2E5WJYZtKoJdi1Id+9Vm65f8vvhUVwW6/whqx5Gqdf8YiU1iqtyc7MF7+1pk662WiQ5a1WfuQG1LpY6u2Z/MB0Jbzt1DL6fBFpUO4ziL6tltdQoL4V1sn1MdCiF2qH432hwWE7JdItcLsGFHC4LYqyRmZJq561TbmbJvfD4uKgMdtT+UR5O9+typUftx8rzUzlDojHNPfYOQ7rJPQ5eKivuUYHBV25JtFRjpMGYG9JFbvQy5afxYw8tDQ3UjlSedQ/VAfWG11be5EGjWE1teokY8Jak65VDWnlk3lbDwQtaP2m0B7utGs4/gfy88ul6kayj2IfIc5n58zonLsvCgqzMXl6PqeSwkdJEGOOFxvSxqwgp0Fl7WYaJbiPPh4lyX4XeYlmaLixH2WJ9+fzWGqXn80a8h9ZvBs+ZUXv81Cjmn9IlDhyZnfCcS3dbNbV7SOwKx1ijWpaE8miWL1W1cZ4cvmVa2XaXaYnL3bgp1F+aRVDWan653km7GXR2ulvLVGvJZ227XUtPS42kx3WGG4jxItko7kflgvhymCVGB43KpmukOpTa22RxWXrbz7UCw8rHeHHefyQftwvQvnR+1xaeY3uFHDPpanmeb/VnY7xbuNcftLrPGWpcq325Q+nBF5o4QzmO0RUQnLicdB+LIcVMAo5yh8usSnwh0Ot4hMikI0QinjFyFqvyAf+rFzYroOJKVNnwnBq6i5j5jdFzArVhZIWtiWpI/Rr/dh8hbL8Trt/Jb/cGiHf83xmjzlZEaH9vQ61/AfCaLBIh+BenSraahjDKEWIZIaZmy6yyxB9EaInuxMjfoz+n6M9E9t4JACVnnvhAQbnUl8QvXwhR43ni11+Jqfnj3sUYE9/UhU8+4Ts1hOUV1oexExld4CETvxLxfaVi4yv+uEQf4etvvyHQ/mWmpzKA01vIpBI1dTKNAFD4v3wizs4SVu3NGJ7V04aHplmQDOP6kBWLLvSJENIG39hiZ9Yv5jvid/MzkPT7+2ej5YhKRU+MzYkbTT1/lYueLtu8xCSUTBuEIiioy2hpzYrXgDDuhAmZGertJERVqagtFuhrFF20w/ZBLlPJejmUsKfudmb1DlnoIw5gESJu4sBji9kBeTr46EKWBJ2Pd1NGYbPpO1tzxCkUuokbADvKs+JSXRlg0At0R1EIw7I1y4YG3QrEMgIgQgn9PSn89aoRwgHbqrzhBP0GnVv4bVZeTXGK/A/WBh6rGhIlqy/8c/2HjAZGDGINEEHVPRn8Q3q1aImV2UUIFJVBdsStIO8/E5bQ69CjA4ZH9yzE3aoB0b/A+eztlyJY/Zi2jU90ukPi2SgnLqRE6M6WCr+HcTwQd0T41AiflPmeBuiY7xF1VyHSUei17EMDiJ6bA+PepXfEqb1l7sHmg8+6Z8HVIN+7GEIutROPXCIPlxGnZqMdtKJ7Siariz1hFd3d2mmP+MKKyTCgr/xuRvB0mo75QqcZiKoBiLy3IvijWV1A05M0ecYSpXZNR6TT5uZ9hZcYFfEeStwRo1PJVWDJMyhxy1zt8rkOBNSVm2eB2CIXyfGTlqVx+0WAfAf1TPD9GQGd5SrlaJhJwyVx8LmlwoXN/Tlkgj4h87/M6ALqoPuNvOg9JX1ICIJ2gQjryhQXVudVKj743KMijv/nUDq+sqFg8+g0r50TkFjMO3h188qYgnwVoXd6ssuFA79ljUWnzGy9lCVNnF/WHz+dBDQhYtv5Pycb2zaLEg+n1z70XxI71G/GpTruTrddteNSe26gjjZEJ6phU1oGntd6dtRwGPYO1wO7CfhKF8uo3nHiXNopE1FSucVhysiT2YqdrUMqp/JshFAVbu5jVocsi0lTWPmTwuo3J4K9BEZ6W7/qqbUDU6rJCOzp7icOBABB9DVKTCK9FCkHRWUFf5IueTHBUHkJmGYBPWxYCQwnBPwe300lTV9hdN6BmGCKH7wY389x8RzNHlcXvJGr/JWT8TmTuY3qMuT/aXWKRcanOausVWkDHVNiF4zGq21OFNn5l3+CaF5fHAr/8/PZ4g1mP0Tq6TJgs+RFmKE7BAszEJW9ixDo91Ov1YzqgQOoELKYBSXuozD/3s14GGVQ2Oyb0P3vpvxN2D2ngg58vz8hLrE6LyW5vGVFFYkwM5+f3tokXeV4RJ3xwSnsVUacgxGGKLRJO6ZKJ0vhliIaoxcpg2aoUg83MGTzyoxxbNDCmrRiossCp4J2j4I88ygUAfIma+y9NQaiM6w4cVmTQbav0F7z/ic38wj8IoRkEd1WG52tOH4eXXOAB9yN9xNdqv7J7kvhFxOjhUAqu2dnFY4/qQP0os2gKe2r+5UZy/nf/4WKG2mDNPvdJ/BUUYG7iCH/3yKILhi5D0QiQmjc/EEfq++m+2mSFT11G7SUmTMqg06pe4XOXW/DyMAz3CrV/U1R5xL46qhzEUA710IzxDEvGVCFleWbqqCySDicZcEEsfpEpzHKCpx66kBcwtlDjkDVOdXlUIzohY/eMu6ubWvC5rNdmdn0mL0m0Gr76Yi/oLK2b1FwpFjnTO2q7SiBneBkHCZw8z/3QYC9JoAbsL2EJ/xog2pOFv5E6dOHrqLuztJui38GgLqE1WaZnMPqaFgAVhsoa6qx9bJ9ZIPIfBL0T5828O3uJLWoa4lJC8+dtdKDzxiLDnWBAyHFIvZAGJI2QaDAxfr6Df0NExqHbCgLqSCJHIzfT8jS0lVvDf4C1fRuU0JmvaiF1jl2/yL1aRU+2SXoQfdSh3AMDF/eCv/8Wx/SOiuMeNdnIhzm7h0VnWDQY6v2lfsGbqQgbVmS5+scmCFghymGFrFZmQFVDZKd5d7/J6AGEP7126msY0awOkNdsWLopL0Ev3CUtFgoZj+Z76D7hrrPA51v/KWXw3qpakRf4KP+p80bsrGWEwkhqAdMuChILWDG4YvhPxH4B88uVBcjLFxWjamkqpJgVgEBhxr/+Mc/HLXQ8MWf5xvOpnw8XWE2GIA30Cy44CWwQCwi/0XEo6m4TxdazPBUNF6jmvFUxt2r2GD2p8MXntmEGJHyp8KPerPSv4iCTyVDS+sVf7M6xNBgJjzz9WeXJPpAcLIrnbkPAGV8dkMEzQe9F4tBE/acoAmoqu55E+iueJmbs96uleYa+IDsfiPJqnKycH8DJ8eHu54m+9b2q2khNHn6S7AsXeiVAJL/Rdg6uZD16TDMpCDB8UEagCkAsOetp3fsP13ed0OfInTHm8Nhvy8ExvYVvQka4ajgN6JoyjwuexoB5scTHKtx6NOdPQaDHl1BnRnBGRCKT/avFjzjq5M1eC0H8dGkF9C6lSV6sBI17SsPG/27Srf9Hny/BXcu1FLUA4/CoTYDwZjXe/hL1HaH+h9nS7Vb7X77Qpkivp06EkjQ/kHnUoQ4PFhqOEIgZj2c+BYhcNcbb2R97sAj+8E20+jRtQf7/GKaKWjWs+yKqGUfm2bTQ4DJda2gO7vTO+GeUBvmwUZTViGR3dl5F3JFKS5AYNl16D46lQESiNjZQpPlnEsljXhiT+K5eRFVC7Qhr0c/qdvF+5aKXbOi7Jr+L1dFt5abZOvDILq/BfXYW/9wQ31k8XE3lLfbs86CNwDZGSrZlPYbqq5Mc8AaFzdUXkjYh75evCpQYRiyUMWSZggc/lcZTkqtJk2R3bLtbalcIft1ekJVyW6vTEeIVp+emC/b3TJV60UIql5re16avzt9sl6jx6cX7RpNVUEzVSqT3rDWg6LXr4TfkfAHf4fiE8B0pDzAowDr+KZhoYe+PHzDr2+AgyIIq504d0QQVtc5FFWyWQIV/oXwma9PJUwaJygYDJ2IrnanNFmRZBK50LUShYsF+h5kt9saXgEEl3PPtycw4IiRykGc6d4Yhbw5B8Qeq1I8oyh1SVy2VZmMMqh0hPgKav+RqrcnVZRWt9WN2Mn6FozPuA7dtS1FvybdgLE6md+5jP87e5gkiEHQMl3A9JmxvEcc8S4B3/Vokq5RXrHzLTzyKwezLU0We3QLzcmOSRx+UNVavQR/9mBKxmsw+t9UuUmXu7UG+VjWXzRbdK0y9p+vcYN0RfSJCHkZcu/3OpHMAG0EWOV7YiMpHJbhYPC2mvFsEnh85QPwDzfCz10PHYEvauAsirrV8RPh6wB8EawijgptPcCpz2C+FdB+rUo8YlagcJi3VvIv69/n8Xt3CGB271sw2ObUI53IOJzgAMVUb+gXYubvSLjqBKkG/aulH8S5YUoNLd0A/+/RjQnMKVjAQRGhfwz5j9hxoGFvruh9C3Kc7o1wbdsIjWz00BoCExiZ4cSEV82crrn+saoG4CbPYEv+Fyi29l+n2Jw66xbF8zMV2//rNZ8H6TXy76TXkDsH4+xqnbbRl2Y9ERbHym0wJLyk4IbmT/75JqAHcRwDOFvqT1bISHFeUsjo8fri5mPtJ/gQR/ri5u/Ik+Q1PHGRxs2xJ6KwKs0JrKSpIddH43V0CgPu9A30bioe94tYm08w729nTIB1P/O17vW6yC35kXP1z5jPdMhGuOnD81q9XKEDZrUhCq/VwTfugT98SXsHqu0PzGF+U+S1c1WAC5G8j9hB/ZB56Sfa1Ym/0fzzXepniLVPpdWk7eMLBX4iROIHj7CzTr4tbGDRZw8ffPPyTPEyzZ9hH1FJmJQTpxQ/XlzPh/dbAki+W0fcgR8HIR7KAleoPTgD16ovsNMN6NbV67OAfNeyMR/9pesEw76bJsh7cWN0rYVjPDcF/GwTKcA69dl1sTqBEzmBO2KTEE0PQSPImMvRuuFHBxkItj7BtSXFkm17xNAWmT1pa6+biCeA3rANjlWjNcDTEf7xghd8/IaKgwzArhrKiAw50YM+6vfKXZ0I97L3jWPI2OpiH0ZoPQ/vYjHQhwRleamXlB2HjxFC0agB8tqRMmMUFjWJajUa0ED/BTs3jh3oFEb4qEWPUeqxn2B05qPvDQwabO5nCvbN+nwxCzt5BXa90SErfnHWjzGf86130IEG04Nu0TfbteZVFdFz7VjymVHNHTbYI7zCuL/Jrrc/lheI1QLaKjHjWUZ2WPn6p88+6uOM+e7PjAA/wt+FuOw9uJ8rJMt8cM8uGB7tMUP22g39+ifz7E8ToKucZfdzJcsvN9o+fIFXv9h/f7dOCUZ/pqKpdevFPk23mqXWsBmsjK7rqy4LkqKwFLNRNZm1estrlH5Ubf8Qe97lIBvzaZOyMSJCVOkJRbbpWgv+jp8Nr9xk5ZuP0S/np0O6TrXqra7uTQf3jWubkKcm8eU3vGUIzZo8njUjhG0GDSYSnyKez9BJWG6GInFWpQsRPGO1G+womt2rlMRLcsgCFAnYMXyGEBfQ4vosyMBtGvbH3DGOQeMdImcKXzGKhjUkOO1WjwKZeqw1H4P766RgdfH7jqhkbQG8YfEmPk4hVEkCnS8T+nYgZv6qKSq8xL8JQULX2BmRh7Nw8RY8S1Ym6Gi6rjk3qqyABY62eKaJ/xB54oFIZCNE+j7wXLC149e1lwRvTDtLxGUD5uMk4qQDJo3B9J1Xy+/+g9d8AjvH2Jl16h19x95t3fPDOijs2/ydvkPzN//OwwT/nXvP3AN5pm3f27d1aba2ehc6Ef15IJg9p5yteU2rE0lodjJ+e7MPHwpEX6HbGi1wNpEHe16nOWyajyq1k3K0HP7vFTVv/AAbxpetrj8tWnBjlMCfzu+LGrif8xbtT/URfoovdfMAcO3MtoHWvwSfPTsdPtv7nzu2nzS7/air++DoxXOh1x2+RMQInCO5j/vwM3zuc3N7lhgNHXYmPiVObxSWX5yD0YPvVqISb7orHWBgbcPUtVFhS2EV2rtSWOF/cL4YRNQvX4g48ccfOoozB7RtnWZ0FwgxqPymRKBD7ggT8I8QWcRcxmhB4AFtqDhkCXAQCFmSYKArErFjCWUlafwctR9NHgB0JxIMoZ8x5URjPkGNv1MIo+MtiKhBqA3/xt3166+4Qb9YDXKiN0ios6pCrCRpTfDSEmrhE2ImMTNGhMbrRBhTmkLwjMrKDjC289wI8wNG7wo2fvAImvmcP4pmlbrlSJo/Szz0ugVNj9GbAXp02pcRl/h4s66FjN/nIvb6Tq6kb3z+3s021QJpD42b7y6GyHGWuBXOd2TWiSKh96I+jdobBpn9McXvty8YI1IKP5HbFxiNWrNHfq+9Pd6jlCN8lhKoDuwv5ied8I5dPOCNz3VrKH8CK24f9NYYm13K4hYdAL1I9I3nv88Asg6Eo3cXS199RPw8jOvOjJ+B8f2HyAMRGIPYOSiNce1bK9gcNeo5kwz4ln6/TJAlrSc2+ESTXDZMsNKJWtO2GqDQ3UMW2xzWMLXD8tVtV3IxYPHvzHKlt1E2Y+zEB+vP79AY2MfBdYNmWnUlS7vQ3ajHyltWJmoAlWN47ogTKxFlWZZk23z27iDKmSrFwfvbJ9PLE+kPSIth9u5/g+L8aK4MZ11vvgzn95sU4gfyZjir/aDcGf7D5t2RRcNrE5+yvl6RE2HkzYZg5OW4OR8CPg+PvhhVd5K8BtN1ho5r/v7+X5otwT+vgI6piKxx+3YJT36BvzYZgL3GRw74f/Bw/595DtnjBu1WnMqemUAmo0QiOhqiUjjRp3GiHbxHnjlEdByghVhWrOk5485v2TDGin4i1jtFIscyeOTotHShjB6lOkuLdyOeUdA4VmxVQ7r3VHVec+4CduiWsy3yHv883w7jfC4nbHjWtz0XMBlOuH6cOh6xnYxO6EkIUZ8Z/3gMmXOE9eANi9PB3USP9eWW45cumGaQ4gZqNXWRR3HLRluWNihtKav8VXTboqNxKzJ5VVMUM/Da445slQMl/uE2BAhE0I8reb3i5oaQ1sCn/oigXtuCG1hG8ry0Y+cknk1+QK+7MDTQGaJJpU4+9qKNYWNS6TepCVVv9cpXMg2TuGMOSkukwf77yUzzqnZhMmd5VmWNahMGzXiX1BLOoCqSUNRF8A1nqoFZpXK9TJeNteQ7NDR8ZgdEJSJKuSl5edrFfgwhOBO7LxtuU4iGelGlmcR/XM4wnfqQuwF5g9l8ZHawi8b1yCo8mpftiG6c/lxJGu39en3+Rv/pUhJFFo/0piZMWdlJJZIt5EmhFWEYdtaxiyutEV/io8Z48RWg7wKsuxrOSt8FcGLwwbT6jJ/fBRP5ZAY7HW7ZYn5NCHdUvmlMJ+JJ97BGDxgvPEtckIw2K87RMpAeqrZLxM3RXF/4TXavYpb0DuLMiSUC7QyIfKEQy6hsrIt7lsARY/unvSVfvhAUzwGKRtB242DiTY7PMAD6sEHmvIX5TBcYqaZ7xoJ9nvgPkcmiBfv8eWqDVyZRm+1kGDKOFW5gpfOr3ufUhx5rt2mQxbltUg5o/ioGebUlvWdd0nQJrHrpHIK7uDX68Grzpc3YH9o0eTFFl3ch2Iwn/CUpAc3aLj1lBkmQbnNGMAXjLAtO3xYQKsCGkILPxDiVobHa6V8LPbiW8DVuaVMUuaE0GcWhhmaoxq/jXPSfwjpfd8q380c+TnGSkNtEeXee+dGXiXfs/pwydm3+cTTGCIMVLyYqctRCk4LVIMoKmp/kY3dpcuAW5u4aiwAHi77ddCgpCEggm/1q+oSpQu4yphRePKLkHVWEcVzLljI4IMOvwMwkZWIcOZlKe+8eC2do/S/PMm3SWpT21qkSR2pkWwGH52HkpIU2olVaTE7ozgytYu/16x1o4plu9N198wcZNRaKHTmfnd+de7VNuvFSk1NjE+92MT5fMqgjjfMtVl5xnlHRbTNmB+JNaCgnbyp5d9p/5kwKgOxN/0T/nwNqRPUE9r4V9U+BNbuPRT1/cmAJZ3J596AKyk3p0La2uUtnAM+J2t5ggP5mIbPsVJmfY4pn/9EZBHNGBlacg+YeaB5gaO/T/wFGUJFH", 12376);
	ILibDuktape_AddCompressedModuleEx(ctx, "notifybar-desktop", _notifybardesktop, "2026-12-01T08:18:50.000+00:00");
	free(_notifybardesktop);
	char *_servicemanager = ILibMemory_Allocate(35821, 0, NULL, NULL);
	memcpy_s(_servicemanager + 0, 35820, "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", 16000);
	memcpy_s(_servicemanager + 16000, 19820, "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", 16000);
	memcpy_s(_servicemanager + 32000, 3820, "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", 3820);
	ILibDuktape_AddCompressedModuleEx(ctx, "service-manager", _servicemanager, "2026-12-04T13:44:07.000+00:00");
	free(_servicemanager);
	char *_windialog = ILibMemory_Allocate(39089, 0, NULL, NULL);
	memcpy_s(_windialog + 0, 39088, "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", 16000);
	memcpy_s(_windialog + 16000, 23088, "4KgItIHd5kM9b5Rxjm8c24XCkVty6uUB4msTRJyGWqUkwEdLbKMZ2AslnA1F2ydffIX7gqDLENcjo1+vSPNgxaNPRTBLVBBXr+nT3ir3eTOpYjKnZ2HMQjd7HWyVckqwlvRqWE7NdQ1F9pkhE0EXxtGSozrMwmYs6fDl3hBNkvY+2hYcjUU0G9+yXWdtjEHYh1JsW/c9M0TaA3Z8D+lGh8o/XiRtxLhnlrRs3M097JrZEGO+Up4IXH7+RIZg6d2l4SBjnX3EkCnHI1lKBqrM2kpJXwb6PgtsfxLnEfIR+zxJ02zJommMUnOduc1QoLHP3lItAJyrqXihMHklJIYbixOn88KtdTryq3X4nQVcYWa5e3Q7CdVoLO0GGbAFWqByOCHDiv3wvFA3Lh+u0XuQIf5Butp69GOuuA2pK5O5P3iU13TGnnlCN958VVpX/+15mZcKR8cok/rc7JXviBO38sfTG9gplRqAVvwa8eINM9FEU+0EJmog6HsmWGUMYJq/7k5ZyLJ85bhCf85OyF0iuY8aRNJ24fj4J4eYBdoczj3NEn3nBGBNhZmKYomWW5KfAmSp7vBWYpmL1GbypGaDDJtmri+d7as8jsoeknbQ2DJob4bkGoC0Hlaofw48oegujQTPAtjb0z1OStGqCuu0lmR3QkIL0v1miJSDfhhFvatzE0yI7Cx8t+nbvMvUBdNFwj5jGK1lJe0Spwm0MjOWv9zM3LsC80QRnM/6U7DmyXGZC5iEPYtUueG5VJsO9U4Kz3pFBN+6W0uCHPhtBZ4nOHoRRbvCXnwWRT3gmpB2XdGvl1KL5LIpvDuJPOerZHWIwAApn4JHHOap8rz5BiSFizYG4Jpzj/FW2DXBlNe6Gs302Z1yQ3zNu62TMiq1Se8+x8rDVuXWFoqnNYR4rDViPGiIbyDUeLSEopUf7enyL6oMvA4k/CrszUeEgGnZqRaSccPxc6+93vFLRD9Lv4Z5aD0anJi9gK4F9ngFcFg26/TSjZWhWPdT1JRmb24oxpF7COqV9WwgSnyIDH31wpl9frDBi66W5q6/6E58POtDPRuwyztAdxJle3JrIVXniey1GrPSMDXhRnhfo4y+XTwatI1nH512ybAgippcDAUDaBkiXp7z833whiqtwvWm2g3pSZ6FkRmKWbOctxN7n95wAjwpS6vuY8TPGjBZts2jl4VoXs1MstvHm9AcxWfYpcbw4sJHrtYurzWCPpuLCoJHGVk2rM87yvFagZr8WtQuB7qgqgXK8uZLIDXlxypEfbzdGgEJXpUPFGmNBruRPT9VX53c3c646BLx7Ul3PXwZGnX1r5J9dQ0Yx2KMGClYAYSwT3nN3ZRm0ZU0dyZ/uuwpziOH2rHQBEAU/fsDgnYIwCuUPy8UcntEQNUppA+AJY24MJUb2soXBIv4vrFU+SGOVmaAbuHvF1kzn72A5ULQc8/H+NTfzQXb9wf22GVIJnvDNVo3GKeReEiOxV1jhpuXMIMIj/v+LsSQcmJIazSrt8s6lsazBpJ+B9LrQ6yC/drJQRCLe33uBdiMYwK6g0sol95Hmmmj+p73QiZ6n8L2s1uTeFkmf2SIDrYL/VB13JEfN8VXrcV5DLtu0dgDpaX+cz4pXUietyCwpaTkqX4zqSlMuqoiBE/kaD53p2h/PohV1CKvJklLFcmwKrxTuXlFpfSd59Ly5e5disbbIVp9elmggZxmK0lDCzS/n6zNBsKCsDigdLkruzCGXeWTiHrzKjs/xGIxswb/EMb04RsX30i19KmXfSm8Scta3yP9sih7Emz39kw3hzkm4lx9K3aQmV6AB0k3xw74Z1WZbKOVz57u71kXI+3aNyNEzVaTFmLzFna1gCiZwTrpGgPNoRBOdOYaYWJ0o5sYu66wV3VwpqvDydJzUKk4haWRJBMSOnjuU07Pwg0f4u1uQequ9y/pzXoMzlJWm0Qcl97iqgLqQZ9VQK83/MkjY9G4X20lB5YA+1Fk6lS28qdbyl6pG0Lr3TpRRR0DeDX9ELpUqjzRIWQPcMosPKPY7BO2Jsgmp/VXFeRKw95Zsku9MhSL9KqP48vaH6eUsVQV+BQpYDTwP3p3Y9dO8gdvtIIEebQvuQ2pGzWVa3mLApOwBgfbsdK27cg0xBLE0mvDGR7SRKtxsVpsMtnfrPtH5frWiIxjTxv7GVGPNLmIyaPD1GQr/BY8L8+6nNnyThCAjGqycOYQFR0WiaXmhSYrms27kkwhWQq51Wto41m7Kz1VTVtKNCEa2MCuL+1inAhVMg/GrwPl0wrNJUWdsmti2fu/5b1pl9pItij6vX9F3i/X9sVtCRAgql71W5pnJCEJkM7t5SU0gwbQLM6t//5CkAOZSdppV1V3r/ty2ZkQ2hGxY8ceY0eE9mRsa8ej5DLAzM+GJwct9Git1RDFRFC3TLedalKhQgRbp2hsJ8LVkFkYRSo1DKMSc1KVsYqUIKVygOX3CRGawylMzlMdnRPV1MfUdRookELE2tyoXcOJhDUwaERVIu4gL6ectR6avj9Ql6Ktngpo6Pql12jj/BT4pJXGrYeUyBDEuc1QXHX2AKOHemdQITYlY8zD+r0sjl0oam1n2yxeKOahOO1mCLShghhhEdNnDYuRCQ/jlZ0xFNuNb3taV0yxtXFSkO0USsa77QrLaC/C4rnKEFI3zVWJEfcDVeJkfBZPAIotAqyguCeKNUeOcrrlXbbapLQLpWm9Xi4qVNl0EB0Js0ZW4ymcn3anfVVvhhSPk3U7mJhsQFUDyNysMk4eQ7znb72MweNuN+TwvTmF4ZgoREx2G31PsoMg2Ag+iJEq4HMmjqyEHpbviFMITPAxcE6clOXpYEK248Fep1SgQw0o3W7CkUNtNM3yq3ywCRUXdVKqlOK2bpwxUudLj7JP5CGay8Nk42muMtyvue64MkWt0E00IDBKJcXi4HS7Yp8zbIzMAvi4DLZZwJU7oYx2uBNJJtCxQkcMtIk7rwkQqnMsPg6VGUIORmMqXQ/QqqOUcYLz8K5dIcKQXDX6gdRMkdaccrjAPa8qZvWsz3r0Z9dSQ58AqwbvHdU7IAWqNCfhIJyiriFgUdhNqZAg1UmL4Bt2HgjWiFkfWIzejWZ21c4Pgxlq+icSTCegi7mXWT5oAp2qy6YIloBlgOqqyKIOAkzBZE6qa8hRZMVkduhh4awULuetPetbRDCm/ZbWD4daKFphDhNQaqrpZhwwRWagc+lU4u3oNNB0YTabItrYzbaNeaoCIQ1jwZBitIEWi6Hvy248rePmKGTrA4KLIpD43TAY+Qq/I+I4PHRzDfOWgyadHVRLbyzkuLeFoMLalUJM5ifUm68YzKqCIzkIBjMoiLYpNCrFE3WAMcZjPWKez4nRSfJxgSIaJKY4eUKWmYfvhgxdLTw3REkEKaaOrunBfKjOFQVCix01XKj5EWpnm8l4g+WnOpeX1KlNGgEJBpzDsDnPjGfLbklMsbDjNvvSWcddd4rZQ7OZTkrggI5YEEq66P5kuT6p7U5M6S1Yl7TcnKMSi24wbIdgFLeerhUJmhVbH8Ycv5uq3bIzfWVOYdhiIxYTeNqOOhiH5xmQqb211ygHw+LB1IN1BzhvJwd3fCaMSAtuRodxNE3zYQCHK3fAHnG6VefUFsQamdWhTUJiOKIX4WZVDrcgZMoHMZYu4eHCKUkVF4dTxCskJw0PMTsE5ssWpxACosIERG5Jk9sxtrJwDOfXGzzCDqcYRBsCh/jKGojdoZ0SrLlQPCHlg0qLu0k4NylsWHOdRWGolCpmFKjACckbEvWXljMiEZhlTWegYnkhs3OMrHQvaLARJyM6OkJR4EGNx8keMaDQUsbsEN8f7S5o9tUkmZ0yYPLdeIj444RZrSeT1pqpYLrJOYSK+yFhWeIOHsg8uu1P7m0bhBq6jKsZvIRb+8WsETAb4zMm7qYzBniCDRELJo1LO26oFfzgQGiILJci2nrEeCXyKx4fHhZLY08K5IAh1WRwJNIDh+uzUyOSFFtV21E1WE87Wa1PyqlKmqpoq6Lb1bOZIhZaahYzOx1hGXbk8MperTJjCGafqIrmIMcr1N83yFxcMBKDGW6RESI28jrPIUJlvKMxnEg3EMx4szk8BapNVZRuX2mEKc3XEm4YNVLo+GSZcoFmwMwgMw9UN935GO0PU3c/pieTwTxMzI6a4ENApowvp56b1QY7iU45dRivNzPVzXx7fWIwTF0gvOVv2O38uN+VboHzkqFvfCZ20Byuc62VLB/4dpKRzqP9dDLsot2gXGqMKYekRAK3NtmxtRCUPBWAcNijAuARE26zSKGqgQYBr7VINoYzcR9tZoZJ0ukU14jOmieatdvPMp5bQti2K6p4YAxYI00RU0k5Yh4is6UoopLo+xYknaTK0nwZeIPxSKsXa1uqiNwuliumpGyBlDFq1MTOarPCofV0So6hQZ6u2k2H8xjNrxCGRulJK4msviQxNee2WLSbG8pR4gz8JKvalqW9Iwhx6502pyiHNFMykXBoMB8riEs2iI9yqV/QvneKgDw1VIAY1pI/8ilWrwOTEUOlpRBuZEhhaoQ4i2xRd4eIUz4vkxIWcwoh46rtan9M4SgZS/6u8NXUnZyoqOVpe7iNtHpL2ksU23pDgy+N/QbYGE5WweTwIzoNRrK/8xerxNIGSUGFIvD8p0vc1oLcUkkJ5wkeIIXvx5PBoC5mkTdWXBJDWBBluCN2xtTY2DRO1hJKYnFTbggbJ4UqFoDWwhNvDp8StMnHQDrlma22W+TAbIcBlWi+G5IwGvGyAujPEIui8ja502hplApoCXHNhPWGjaXCKnYseSvBZGg+q5wxrQuT5VIs59Bqwm+2gdmomjzbO4wc0hg7KnBZthD2iO26oUttMAJoy+CUjHPT9ZfjtaHHjUClpYfSAUWGOTo/ajO16FbItsZpmGpIOJengr9KCSOrpF0aNLsU7Q/YnZosOnbI2Jyv4k6eIigk5iuPVRGxsWtYsj1no22Hg3mnZUZItJiwhDOyCQZekSILBdKrVZsIVUgzaMMzsJmmTo7VHAh4pAZSRwhhcjC0Uyr2oPliEe7EIKP2E5haG2uCQJltRxQdthqqIwENCyrAkHrjyLPFachlraLrucFCsI0UM3ZHJ+oibEfUEISOS3fdQIccuNHM0da0IM48EK8OR8YoVos9i0lMu3YRQ5AcWQDCU9nhAGrjFZ6oWKQmGKzFlduR09RscInHsRM08MnTadch8ibo1otks/CpctPW1lZM9P2IWjcliZOoicsYs5mTWUYc1NRJ4SkeRzl+glqk2TcxNz+q7qnp1tPKdvyKOvlzMmdPh8mKZPm2ccj1FF7YrIGt2W0+3JjtdLgRCa3z9u5uHhjUqsEc4M1FvlFOFrTKnMaWSC6yVtoFnr2p2WpiqnglSmW9tmA71AboFDsNIJkX2YmunrYoruULuQhTAgRyJKb5zfbkYW409xq0Dbf51Js0U78+FTrCEpqKd5TE0lRl6ugiRaWtirbHfYVND5LgTSc9H/jrTcIUcbKebUphr29r2rUGx7EyOq5Qye+YLPZQKsINLJOxlYdJkzjpfYOBXDVzfDRMYa+oQ6z0/Y5deKlUtXvfHihq4rEnhSznp2pgNl03yGL5FImx2KmWNB7NjiUKnNS11uyjKdnwIVOnGCeam3lU53MLY8MW6ojDcAJR+3hqF6dKqWaisoTgOcYQmEHOJHokme0uGmJhJI3ZFIS/8nYxOWxReLKKxMVEhIRqYZfFcRAUTZSM4f00oi1hn0BCgsUrP1CR2X6eFEdNdbKGBETma28+3CKOuKnNUWVsSPvUbk+oOFwoiIauB07dYttUTfR4y6ZpYIpSwPArmF42W9QnHJnLQ6cIT0BIDtNCIcOTSQ4WutHpm3Si13TiIuUOOKrDGK9mUHfYISFKL8KaNtrgkKBbY5z3TsrKjGoZ2ItpQxR7lwahFolutIrAliMKSmpq0iEKIbYaF2AqHuHAFm1P4+BQKx5aisWYnYwP6KyZgfCs2fn7U1exOOaRJ50PLLLB7E23qqsFREBlGBKEKJBaAZg+wmEMOsK0fLLrxgXevGSM6pnUaN4JckcqOzYw6cjwSIagaCT4jBz5WqSs8HqXbCzfL0RR83RlMmh32tZGTAmDEeU0nXTaQaM6kpLmsOSWxEZDRWqAg9g8byCswkpijkjb4bixEp/J5ofxaDSHSEa2HBU1jouQ8oDru94bjUMtEiVSReyQ5tYaGIsKtQxJzMwFsZllNp+tKETZNVSkzZxSc/HUryV6wKIuR4tyXYrIISXsiX4Y780uaMfA2RuEGSrjInCTEptd6pbI13I3MpYbCzDlfmVmxVw29QPRmXgDYv3FDB0FdSDa8/m+KbAKQZQmHyrQIrMKntuzmlWMoREy0rVgAp/Y9cJClxtTRfY6rJiz7RErNlK12s0YfFSFDjMfwDEzXncjd7AsLB9uUEKpt8ppsVlj3d4y8fVIwQOL6hZ0erBwPZos9OLkFVVi7L29dJqijUklpyrqJNIEjkqiKMhhiiAJcUTNYMlmQYENtm19EsfAVfOxBJolWOqPKgjiIUR328ab4PwOWwEbT9InlVAcSyJjTlfXIMrF6bk9O/FyvCPdpvTWrjvad0Sc+wEisiSvUOneEa3xiYJSMp+filaWwvFBmbmuEoyQ8YLgMxle6iAyIZnTdgMCS1p3K1ueZdvDaFbqJpbiTUhSxHRHTLM1wliLJnCGwOeUE6BjUpwIticXko8bqN2gc0iq+QIdp4cRMJHj+RwhCG8eNwpAsORjnwSxpH5KoMAmGqM09UKMXahiuIUSIAuWZQcNL/oWjLphk0ixrDbECPWpXLbSpPK7ANkrWDpXN8BxzVaYPjxGc4YpkzG5GEDTpexPMZvnBTuXpuOdBycQBE9F1FqYLeaHI6Tp1KhyGQzRqn2wb2yHzWIgroiwOZ0yXqSBRCuL4W4w25LmuBoPOh07bGfIYTjl5zWLUTt1VdOnGSaELZZwJyfUU3a/EstT2u63ZGekg46ATFfBovVWj+O67KzxoZ57flYnEJwnia6fMASGeWDTkTyn58t2Kloro4NFTB6gqCWLooiRJEE2DbN2A5j3V3LMzYgsViXIlshm0Eb7ruEToNDSunZJnvdTCxk7SzrqT3Fg6oEBIsIPsmah7eeZzLXKZBjzzGGRGJYTKD407Ai2EWqdz3gYy9YsOWxT+XQMIBqaVsleVYn1pCgrAYPmgy0zCytgadUp52CHOavMT7lYR3jc5ZstwplxdXB9jc1tms3KwT7ZSTy2CCRMDNZLvppjXoul4loSKQIaBis2zONjHeDNJIrTZiGMa7UekeEIw4fzppCOLMVsIIsxMWYiV5PgKMxiVGBVjNxGKw9hzWGCZcDnQUx2ecQ7pzGO3rjma7URQeRMsMsdNFg7fkOhecIiS5ccEYKDRExsRXPXHbhreUytkTCcZsvjaLeBlBFzGkw0YLvtQESWuRBY8/6eCY6NbE72V6a9CzqXU9wEY1lG0Aa4O4Pi1Ce341UZTsa0MzfcdDwgyJWEMZjamUZdH4LcG6QHiG3JZQiMDjeZpQqPlsxcRPY1OhRcRwkz2AtWIhfsbXM2QKJDPe0cxjVgslMbXQ+nG0jqdht3dZQw8mSpNAZXs205Wi2mXTUtJ6Ufs9I2yb3RbDZv95A07Nr5brpoIbE5KiKf1YpAjndOHObzo8liHDvCFwGb2uIinM1EXMHYsetvSB5JNk0BLAatHoRTha0nq23C2uF4rLr5DIPCjboYBDCBKFY44AcCOZ36AVuKBmlEGFm4choRoq/u5ocOikZ+7CQcSqijnb2daYcR4e2XdSbzynB+muXidrDjXJUqiQZDmHLSQpq/Hh2xMu5mutOu56h3wsQ4bFYJV83IuJMEcuHPykby28GshYj9ioLXdoZhDUrKKrwZcUye4A02SNDS7TShy/BjakwTjnQmuCfr+ymxxePxaApD7WS5gLBj0u82CyMKc/hiyQQBS5cWPVzNT+beK4h1mGHxcWLJ+mDTrVF21M4C2cShYxKg8qjf2HfCqNzkPHSdn7LNPINnfI5k5Ern9Dah2MAOiOoUEIwSrJE88dQUGkvjrbqHT2SnYJy2aToKSTEz8tbEgCgGqRJ0G4qXaDMo8WLUHQ8BfmD3G26ahWVz2nQRCi0mythrmlOATHv8ChDJzUAMriHVBGKPAzYdBlYiuXRCrldbgtxjdKcdGXaC0ZKzNfCFIZMT8gSVpT/o7CnhyTVGBkISRAEZmb5PNraxGeMjn0GjpRdAXQnUjj8cY9JMxBJd9HcxGBmGdSUKreRBDkYhZHixIonWdEsHMM6EMKSCxJStD+/W/tqabrtjNxSXxwOiWoKAh0i9SKzUKcp6sNlSjSNB3tTwWQfDuM7D+eiULoa1oBocu0ZW+OhASzjuCQo+gMhqLbVrojgpULROTHMR2CQ3kCml9IcTeA4FIQiaIMAQrHXg9sSOR/EOF0/rsJAWWFWtx/5qdaplyg3W/V1gDbNMtms8n84EgUIRTA1ofMsNjnMKq3TfZFk8813LQCXNWawP3DGSd8XxRGyHKsIh5oSatCWPWxPhkIlJq8zFSm8lnRppWTjYI9FgEDUqBhEmhquraR54gmntTCfDm9NwuPHzzY7l6BJrSIkFobU0qvEgo1XczAnymDW0nwmaQ3Ym4TLTbQZcEWVve5usPpFN1+DE2KExLTQRE6EhunZ3+IlUMT2YSCo7UYHzOhi7OVPHhB93x3yusoZk+lw4bEUVYxZVN5+2g8E0XCIzgdjlKomZKr8R0XCh29OxdpCdLdxfGDFENGOJr4j1uJgKGOZSvKmaUjJd7WcClqYIAccZSS5wH5uSIj4T/BZdk7tAY/fV2ClNgpis2pblCnThY3PecmVXk1hzQIatm2TM2BuxUkM7bkEnXs3rLsYxC20neMGmPlZ7PBSrCmJy1lK1EdD5KkVHMy/Cobmk28ZxFhi67c1M57DGxgXHpxuTmkYksLUyLDJHfT/DN0dbLqI9nwwQG5OVVVMEK0V1Q74QdJkyEZk51tmyagp9X4kKHnYzZhDH2508OxkqVi22UTQ7KfuQiRO8PWDtyKDKyMAKjhEpEzDXHiZIXBFmPpzNBLIgqeNWX1pwwvuFO+ZwifYHJT9t+M0G58UIOGAT1pjSjJthvMof4maoJkhrIo4FnI725DSRa5ITXBPyvFgMgGshEcIGA5Gn5sKWZAU48KWAWfHMuMhn+ex42BXTDhO4ZEZa3lHENxyN5nmUJBJcz/3jbMfJhZZawcQ4NHoxPxSKEiglqeOHgHRJFN22+ZBA3JSZimYW8MS+HfGECwiTI5jnNuzeLrMZx2DlgGQ33kwUoXGct+xwIXBdGMijrXyiMU7KAmaZD+dj17QAbGJiEIjVFzHJTUrLXDrOmJI23g6V5JnY0NbYXwTDETtHFC9piN2oSxa8y2ezQKk0FMFXHWyu8B3mLEd8UVmaFXKd0e6z2DxWkznaQsMENzREwRSHhPmu48RGUWmT16RZkTWj+TqF2Wwb7AaGqCP8dJbXrb2EDSKrV8QUHqNw5ER1Ru34ob0mslU+tjo8YoAGpDRza2c4U6zTOD26yBEj+SRK/Jnr741yFW9c1XG26Savo2ppLBwLlYotcOZNkj8afcJa263bgHTwCY5jmCIxGr0RTJ2UDpEgTqVcH6Lz4cqPvZYaaqZgSKvdKQowU54rRhalTlIKoSawk7IpZmydT0WExDlMBwFEQHY6lxu8hZeGKOhFpiIwmS7Z1UoIdBnIacISYxVXTHIDr1fhmpvmwHfEg9pROMKTvFDqNxaMEGlZaP4oCnXEm+b1Dtm5Gicxoy3cddO57a0jnbBO+WrU0UEch3qXsIEENLkV5LGGqaE3r4WG3QRIIR43I5iij0IQmEZuFus9CR2Ba89grLpVYRCEnYJNpOenCVAb6oEczYv1iZSAk4FxAhNQKYzl/bXAOXSYLhED9KpikjSctsjIXwPlQpSujWvzcYYfsCkBJ5mKxR3hFLJNrinGggVqg+wWceZm+DZbxDQxFjNMWQIroLU102LLemzVGR6DZltyVY/SiJL4ApkNkcIdifbAk+RUPjrIOfGAodTBEAfrVDUGiZ1RuBkYaaOXjdG4WmCzAUk5mt4dFscdxwmD0B5aIJRlMmEZ0gR6lFFsoQotQak5HeTqoW4hrIAK0g/IhBoDH2sn1vxogRsOFQC7azWo2/KL4yhTiWDMEDbhoiE3wjGEm+CbgiYwgj4wI4IkjZUr4BBbQPCxAUEKHhMrbsYQZqB6u/EUixBMSLTOGMgb2TxoJFSBQmdXNcKkRBamNDcETs0MrduAMM4kDtzED0JzGOFtbh4Hs8FEGo1P3LJlK8OVswyPMGGJmdRpXOmjajiCMWvollFa5bji7rVAnsqkSSb7nGG2AYFtUgRf+tKR21EqFaRoQiw1Dttnco6i6AZr9jnJCWN3I9FNlcgz2MSB72YiO/SAhTsDuHsFA81qxZ8j8Hjl7F3M2mgd3N8jQNpNPBx2U42UhzbKdFjHBA7jrTdjzUuDfbRdLkb7BbbomHUXygx12uaFAw8mqeWfMJXXlZQRC5kwZoZnBYto7xIMp7OrBJ9YwOOpPH92mkjQkgGAdDqkkuHMRJYNhQ3hcV0zaZyVJ3NAObjJpqYV6asBNtlTIxwdw5RlCkk7DKgBOzVxa+p046PMyJrGN2Xq8YDHMLw1EJEktXYSdUg82Wk70SfUkz8fSqGaFyoIaMtBAbm+pJEBSagMzkiYRGO44LS7jji6zEFHFqU4c8qui1n+UB5aae7YG8FQJM2nGBKGB8FMJXGihM2qHQ0HQrGjfb1FWUhgLWaOEYGFJjmx66ZczXHNvLAqJpiMt2kZ1mafodAcd8aJztapBzMdzmuI9Xngo5CN2i1LYh2cr/Zulw16Ijp3PIvjY7CxC/yk+PC6m47cxGB5aVKPVmSAaZixJ0/CbEBgBcVwXRNlx5xbhRZvbVS7QMuawbGlNYdVmNb1rZ+K88Ns0BoYgWlRg9UDBwdeAKZiNLakigUE7PzKPyJWFfhkdoq1qglCbM2ZjnXUTQNwPuWSU+HA+p2M0T4f7kWcaNgpO0yqgOmSeSvQRzwFxnW2PKkdOleXccqLS4ygEkaKsEPTmCY2oubWAD1aztElU3rXcIKneGs86OeBwgN+PGqP1frkjdzFuoq3YeTjFLyb7GnLsqlNGagzgmVgZLsIyT1xWCnCvtFinhIHZpbLUSOdRvMpt/N3MjZv/KacBg2ELencC8ZHTqnVhTtcK4NDAmUI2/RXTreS2EgYbDQqIK0Eu1sEBhRaEfMdMuBqf9DsVkU6TYRtvh2s5jhvYKafY+oCUwdHElFAcIYLRkQ2BIou26QYy0OsHFrj0dhAoXF72AsNTzLugJCkdhthFMYjdYQoY9omvaE1yIYogfEbE6MXo3kon9rVYToPBicQe2widTpHk0Ht12jeUE09POnzbHKsaktLiwMQc4GtpeLgLasYkX15s6pirlWqDRps/DRwVvsJyfk+VTAhE7hZtOGlfpGG8kakYVXcijQNKVlQOSEmAcXgxKL0mM1xvg34iFnRPNJiwPEd4NKyFIZEGNJBCcvDqsg3flWl49pnVgw0XqJYA9OOGhH9+rZ+MDEPoYRIPVlSZ8qzsOk0fgwUhFM7AsKPSDaom2OwW8ZRrKMsBwYwyMHcC8pu4sTSqZisrcHJMDOu4UzIW6XDvN/NSVKj5WjV7yEgsaXtF+bGshssow70bixaS9dFfSFeC/Fkb0PH2Wa9xUjXMk2Z3NnQKsabBoO4dtXu80yXpiibAf+12wYZlDozGQU6bmp0NUfLrIItpvTGwfV1uhyryRL1S2CUKy/dbKCZN+xWssqfXMNlW3Z8ED17VcvoahytNCOwT/JxBRMhvpfm7FgVy2xjm9sRkwyS+VJfQNqQwpY5Teaky+04LA1IBHb2NSakVuOaNLrQfL2ZdXGonYamLEM7edTwlOKssiPWhG3j4CxdBeK+RUcBbRyVTQ5NZoP5jl4MDrWOUBNp74m5X+7z2oSPQ3I0Xqlxw9fseIjWKbCNiLEQAzVquw2uSny9MQb7Eu/gEGMFhhZEuhOmbSVUprDBq1YmWxaoKBhX46wxm03B+tEUq1prqu87jsfQZaZNCXwFNFm+WK3gwve6zDvRG08hJxtoPNjPSmiOqupqszQGUZsOZx5tdFC1ptVEpTt+4eHoiaSw0yYbjxZZhLEg4p7vceAJrnF6uYpynt2sIuAhwYYlSoN6uLJQcjHSG5QKpRNuMGZ0mpNwQEnmuOycmbubnWpv0jlxrYi7aXmcL712dsqs/Wk39o8Lm0wPszmPq6Q+brwBP4xgr04wQ1fXtnWYZ/b2EI1OohNg4YJA/JkkIIeAmzaLplCJZE4j6h5FcZ2uiIQQq1N9cPJGgjolcgIbQVtcnHKEtIdJebCP8ilJSU4yTfvTQsGorP1MgaABiAnrg5HVINbablndgMaUgS2W/iFdlZQrLw8N4qwTPY6CAlZnqLqlcBXFtx7Kejmceli7GYneBnGDRYOvecp1lIKVszlRm3pFwgMr9Q08pQeYCbyKTaYbukxA5iGhpYhi8Z28Cmc1QWmDrvMH/pDKR+VgBiFHGMp8cwBwSkMK9l0IO2BckBdLE4Ha8QZCgTE/MgjBnGblcmsSgEZSW6NWOqfcBAPcgx8anEbxKR0E8oZYL6l22PgcTc8jqgQzqSN+gKkSwzeIMtjzYhEiqSMYG9OmywCGhsHQ9ObQqhxNqmA9KSLDVbEFpo1X5FbtcLG/q7QIcGwz0jZE4m4XUYvBU0oDIUOxURd7WjAIPRMLFENFfZJQyJJPxJoQOtegOXmErGUMD426XZsTECq13NCFNnnRdBQPKWzANAtEWsw7Xe9UeLsqh4Q7tkvdRU7TdUZjpHxYIKux51eQz3DLEUn6xfG0GSUYkIw2IAg1lVSMI6fxpOn0Dous0E1tYwxL2HC2HDOQrkyPk62KNToaLdYoV2bVziQyeQxckWEIK5vFfDicR5P8ICBtjavYicHwfY5YhbkWN4G6Yox4HtDTEW4eqUY/+XCNtikxHNl5DhmSop4SgSpoGKbcApcz4NUAnqYZ6zTG/BDo1d6VRqMMo4MpQ2xyaWg3YYTv6zVletlsJ2gTE5WP68ac5WSZ+zEMxrwWHcoc7dmTuPIGfnqaDmfNiaMTurAFIMd5hy9GmE0yyHYT5cA3M6dzbdstJg60xXdMgNdMycBp6YbxoJioHFyxhk0PjT1szDlgC3JnCbSTo/oIiFh0vQWRWr5pWxHB5MieUSZBb4BXOZ4XArPSvXy9HckqjOAqPqKP1kGjkmDcv2fFFh3PQAc5T+Ns//0oSM1qtRCwCk76+0hmrrWbpskKUCXrv7tLLbH3Bz5bwP3rWILx5iAp9kBTcfj8bpddwRu6tudLvujv3oDXyOAwGRoaaBd8Jw3Dio6CtsbdgwwcNHw0PbHDmsqI892AGQiTYml40HR1G/KAf/FKsW1vBSfBrv8OcDTtYxJjuq2rnIAtjmU7109CkBpG/x3gqC/Wxn5PzDSPhDDUd2i9BmHhbnB+Fw8V0/peq9SEID48vP6n/RqBD998tQ/Tv9sH39+/2qdBDivj1qt9cCF+fLXP2BhqIPhQcQ+zEptrJtgMWxz8Vkg6DemMreVtxELahGRuHvCpZuC4MNqT+nS6mZ2O5HKrL04ggJknC940ZoOOPQaydwyzvA333MigAw6ziCHwFZ2oAZZSXGNbvhMJilFLEy9SruDUH3heiQ46ElotQqq6BiF7Cw2geoYNeQWdzv3T5DRQFGisI65vdSNmkQcjb8927VpeWXGeocrYFydu7o/LaZvhqik2g+2QhMoVOpuok6kztullRmAps1iHS4TvdjJ7AiF4NW/2Dq5utWjPEHBmLWPTYgKTMBzYHOqssegOjGYUiJWgDjxazzcrXbB5jV8OKYoxjaXQhZjk0ryhGlYY0Ow0PCYVRchaFmw1eeRRw4MoNHPHIOmltqLwxNSC9ODo5pYWoPHYlxmb3S116YBEGL08WPFRg2RpsB0QhEtje2km2FywH9gSxWdqdwh4hQYxUpaZGpe2++NGJjRtN7IYSxBQMzlplmR0IZ9m7V6cbzZzfl9B42TslVZe75QlrvcvDThJ3aj2I382s8aU1Zqk548DIF+17DD2xse5mEzyo8MMd8fmMJcHQmAtZwqsZmnL7KYClXVkLdTMKp4SgTBb8rswStx0fWj3i5A/rly9GgyFrT6dbYTZfOfMNniU9V7OxLZ9K5G2CGQlumHCgh3hWSyL82M02FSpBSzIIpxia6EzwUQJWJbPkG4yHLe6hdphjR+PRektNHbIaMNgvlo7kB3OgavLdNExR5HTaKqUx9KWkP69jwMdBpo6I9bj4cLe5JtxQyY72doep2tU7NLjsUN5msU6k19M1yM0mDSHk0HwYcN5BdJO8DJOkozSKRDoELLtUm0WyGg2jWrFGfLEHrjYasDDwLFktge1Y/EMoyayvWCzFlgojqZUjSUzTJqksayN18jQkiMfwg8ESU/VEPG7INP503LWhY2pzQ4iiFWP8xl85LASnRLr6cFmZno5gyeMmtGAnQicrkdh5mVeyEMVAhfT3ES1lRDx0XIqHXKWxGhhgZMcrqakmubTYxFkhkEGx2nSSsByIwQBjwbIvmkdI2RmMkEYqRrzAScuT3i4F3BMW+7EDhGzulhlkeq6dT00qMBBra5ypqg7ViqmaUbkaYkeTR4TEwuphlpqE7stpMX4hDc3Rw6wbAlsyfEw0FG4rixNzwKBSEh5OgsZ/EBzy+Wy2fN7c4jtSe1ogkijEDDHPEY+MFUY4GtCVlFzpJIMUwi6v4y4hTZerst6dlI8+jieIhwpdrM1VFkpKlDkYmj5sANDFAWiRnQloev9otG0bpFtxFXkRHogHHG30hxqefT5leszYXDk5M2mCHkFx0VmT7dze81kwUrN5t4iUBG3QiFfcLvZQjOzJIwOnGJ7km8IqrET7Em91jzR8SEOw7dqO9wvqEwaurqJSIh1KOhApXBme5pi0XonaknotZMlQxIqwjcasVa4cehoWJNr0ZKzshE0DB0bC8Ytxjl0pqEHCNXJwTRTtv7QX9Z+o471zKrQYzscQ0XAMSq77J1lfM9qWN62fASKXI6oWSrhAguHAwF1tJ94nrJDvJnZlKosDocbZureTulLYJEUbEkt9GfvIVWAVaaevSqzf+Hu1/4uQmYpG+d3+vZvPO1fZnfIsyQqnr0//L7ow6dfzxCM9M2Xi1+AJK8o7MBTquRwDd1E6d+Ty6O/H8CzHvwMD1oIASAjfSFyzwaKxC6j2lPyrO0+fpAKv/TcqPzixvFjDY2V3qyghXFjH6IHeAB6DyV5ZZi5AIB9+J5oJfiUPOAduNHhzWYZ8DCuikc0euAXDfcgeNS/GE7zyqVXZHHVvxq9B38D+lJyqUMDSj/h894K/dUn34VnL6837Ctcqn6jBhkVh6zwzi80/BZYbjdnmKXnlNw3AOnc+1Y7Yma753beNXzGu7xpkcntQxg5BZGlpdeW76jBZnl0AtB2/K6JeaimRK0X01me2O/pZOXlZeS8swvAIxzAPj9ksd2DSpn7LUIBcC3JsjKM0uA7oIBNtdLOy+pb89wDhVXpZs0Zyb/9za9Sp8fjTiMwkfpY2/HnO/cQffrbf//tDvz0AuLbTpnlQETAwzvobj799fwo98oqT+8+Aui7/3UPBJr8/anJoswB2l+XDP6xuG4Q1ASt9cXw57v+36dLi2Xenf9eIB+ge9jiS3GIo/Ljh88f7mHvMbhv5wBUkQfo+rH8L/ifnz7fXX0fvvg++uen+yZ+P/927BLooY+nT1dd//5sgODv83H1Peaf74LPd9uHYT3C3v2fu49B/xpZ9FP/cdt/HE4/PW+gn5yvN1qJ/L7y//jtLq3i+O5//s+77cOXTy8I89Df9kV/+VN/TwPx4sK7Qdiv/ZyCGv/z", 16000);
	memcpy_s(_windialog + 32000, 7088, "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", 7088);
	ILibDuktape_AddCompressedModuleEx(ctx, "win-dialog", _windialog, "2026-12-01T08:18:50.000+00:00");
	free(_windialog);
	char *_winuserconsent = ILibMemory_Allocate(53813, 0, NULL, NULL);
	memcpy_s(_winuserconsent + 0, 53812, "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", 16000);
	memcpy_s(_winuserconsent + 16000, 37812, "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", 16000);
	memcpy_s(_winuserconsent + 32000, 21812, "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", 16000);
	memcpy_s(_winuserconsent + 48000, 5812, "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", 5812);
	ILibDuktape_AddCompressedModuleEx(ctx, "win-userconsent", _winuserconsent, "2026-12-01T08:18:50.000+00:00");
	free(_winuserconsent);
	// }} END OF AUTO-GENERATED BODY
	duk_peval_string_noresult(ctx, "Object.defineProperty(this, 'wget', {get: function() { return(require('wget'));}});");
	duk_peval_string_noresult(ctx, "Object.defineProperty(process, 'arch', {get: function() {return( require('os').arch());}});");
	duk_peval_string_noresult(ctx, "addCompressedModule('code-utils', Buffer.from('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', 'base64'), '2022-12-14T18:05:36.000+00:00');");

}

void ILibDuktape_ChainViewer_PostSelect(void* object, int slct, fd_set *readset, fd_set *writeset, fd_set *errorset)
{
	duk_context *ctx = (duk_context*)((void**)((ILibTransport*)object)->ChainLink.ExtraMemoryPtr)[0];
	void *hptr = ((void**)((ILibTransport*)object)->ChainLink.ExtraMemoryPtr)[1];
	int top = duk_get_top(ctx);
	char *m;
	duk_push_heapptr(ctx, hptr);										// [this]
	if (ILibDuktape_EventEmitter_HasListenersEx(ctx, -1, "PostSelect"))
	{
		ILibDuktape_EventEmitter_SetupEmit(ctx, hptr, "PostSelect");	// [this][emit][this][name]
		duk_push_int(ctx, slct);										// [this][emit][this][name][select]
		m = ILibChain_GetMetaDataFromDescriptorSet(Duktape_GetChain(ctx), readset, writeset, errorset);
		duk_push_string(ctx, m);										// [this][emit][this][name][select][string]
		if (duk_pcall_method(ctx, 3) != 0) { ILibDuktape_Process_UncaughtExceptionEx(ctx, "ChainViewer.emit('PostSelect'): Error "); }
		duk_pop(ctx);													// [this]
	}

	duk_get_prop_string(ctx, -1, ILibDuktape_ChainViewer_PromiseList);	// [this][list]
	while (duk_get_length(ctx, -1) > 0)
	{
		m = ILibChain_GetMetaDataFromDescriptorSetEx(duk_ctx_chain(ctx), readset, writeset, errorset);
		duk_array_shift(ctx, -1);										// [this][list][promise]
		duk_get_prop_string(ctx, -1, "_RES");							// [this][list][promise][RES]
		duk_swap_top(ctx, -2);											// [this][list][RES][this]
		duk_push_string(ctx, m);										// [this][list][RES][this][str]
		duk_pcall_method(ctx, 1); duk_pop(ctx);							// [this][list]
		ILibMemory_Free(m);
	}

	duk_set_top(ctx, top);
}

extern void ILibPrependToChain(void *Chain, void *object);

duk_ret_t ILibDuktape_ChainViewer_getSnapshot_promise(duk_context *ctx)
{
	duk_push_this(ctx);										// [promise]
	duk_dup(ctx, 0); duk_put_prop_string(ctx, -2, "_RES");
	duk_dup(ctx, 1); duk_put_prop_string(ctx, -2, "_REJ");
	return(0);
}
duk_ret_t ILibDuktape_ChainViewer_getSnapshot(duk_context *ctx)
{
	duk_push_this(ctx);															// [viewer]
	duk_get_prop_string(ctx, -1, ILibDuktape_ChainViewer_PromiseList);			// [viewer][list]
	duk_eval_string(ctx, "require('promise')");									// [viewer][list][promise]
	duk_push_c_function(ctx, ILibDuktape_ChainViewer_getSnapshot_promise, 2);	// [viewer][list][promise][func]
	duk_new(ctx, 1);															// [viewer][list][promise]
	duk_dup(ctx, -1);															// [viewer][list][promise][promise]
	duk_put_prop_index(ctx, -3, (duk_uarridx_t)duk_get_length(ctx, -3));		// [viewer][list][promise]
	ILibForceUnBlockChain(duk_ctx_chain(ctx));
	return(1);
}
duk_ret_t ILibDutkape_ChainViewer_cleanup(duk_context *ctx)
{
	duk_push_current_function(ctx);
	void *link = Duktape_GetPointerProperty(ctx, -1, "pointer");
	ILibChain_SafeRemove(duk_ctx_chain(ctx), link);
	return(0);
}
duk_ret_t ILibDuktape_ChainViewer_getTimerInfo(duk_context *ctx)
{
	char *v = ILibChain_GetMetadataForTimers(duk_ctx_chain(ctx));
	duk_push_string(ctx, v);
	ILibMemory_Free(v);
	return(1);
}
void ILibDuktape_ChainViewer_Push(duk_context *ctx, void *chain)
{
	duk_push_object(ctx);													// [viewer]

	ILibTransport *t = (ILibTransport*)ILibChain_Link_Allocate(sizeof(ILibTransport), 2*sizeof(void*));
	t->ChainLink.MetaData = ILibMemory_SmartAllocate_FromString("ILibDuktape_ChainViewer");
	t->ChainLink.PostSelectHandler = ILibDuktape_ChainViewer_PostSelect;
	((void**)t->ChainLink.ExtraMemoryPtr)[0] = ctx;
	((void**)t->ChainLink.ExtraMemoryPtr)[1] = duk_get_heapptr(ctx, -1);
	ILibDuktape_EventEmitter *emitter = ILibDuktape_EventEmitter_Create(ctx);
	ILibDuktape_EventEmitter_CreateEventEx(emitter, "PostSelect");
	ILibDuktape_CreateInstanceMethod(ctx, "getSnapshot", ILibDuktape_ChainViewer_getSnapshot, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "getTimerInfo", ILibDuktape_ChainViewer_getTimerInfo, 0);
	duk_push_array(ctx); duk_put_prop_string(ctx, -2, ILibDuktape_ChainViewer_PromiseList);
	ILibPrependToChain(chain, (void*)t);

	duk_push_heapptr(ctx, ILibDuktape_GetProcessObject(ctx));				// [viewer][process]
	duk_events_setup_on(ctx, -1, "exit", ILibDutkape_ChainViewer_cleanup);	// [viewer][process][on][this][exit][func]
	duk_push_pointer(ctx, t); duk_put_prop_string(ctx, -2, "pointer");
	duk_pcall_method(ctx, 2); duk_pop_2(ctx);								// [viewer]
}

duk_ret_t ILibDuktape_httpHeaders(duk_context *ctx)
{
	ILibHTTPPacket *packet = NULL;
	packetheader_field_node *node;
	int headersOnly = duk_get_top(ctx) > 1 ? (duk_require_boolean(ctx, 1) ? 1 : 0) : 0;

	duk_size_t bufferLen;
	char *buffer = (char*)Duktape_GetBuffer(ctx, 0, &bufferLen);

	packet = ILibParsePacketHeader(buffer, 0, (int)bufferLen);
	if (packet == NULL) { return(ILibDuktape_Error(ctx, "http-headers(): Error parsing data")); }

	if (headersOnly == 0)
	{
		duk_push_object(ctx);
		if (packet->Directive != NULL)
		{
			duk_push_lstring(ctx, packet->Directive, packet->DirectiveLength);
			duk_put_prop_string(ctx, -2, "method");
			duk_push_lstring(ctx, packet->DirectiveObj, packet->DirectiveObjLength);
			duk_put_prop_string(ctx, -2, "url");
		}
		else
		{
			duk_push_int(ctx, packet->StatusCode);
			duk_put_prop_string(ctx, -2, "statusCode");
			duk_push_lstring(ctx, packet->StatusData, packet->StatusDataLength);
			duk_put_prop_string(ctx, -2, "statusMessage");
		}
		if (packet->VersionLength == 3)
		{
			duk_push_object(ctx);
			duk_push_lstring(ctx, packet->Version, 1);
			duk_put_prop_string(ctx, -2, "major");
			duk_push_lstring(ctx, packet->Version + 2, 1);
			duk_put_prop_string(ctx, -2, "minor");
			duk_put_prop_string(ctx, -2, "version");
		}
	}

	duk_push_object(ctx);		// headers
	node = packet->FirstField;
	while (node != NULL)
	{
		duk_push_lstring(ctx, node->Field, node->FieldLength);			// [str]
		duk_get_prop_string(ctx, -1, "toLowerCase");					// [str][toLower]
		duk_swap_top(ctx, -2);											// [toLower][this]
		duk_call_method(ctx, 0);										// [result]
		duk_push_lstring(ctx, node->FieldData, node->FieldDataLength);
		duk_put_prop(ctx, -3);
		node = node->NextField;
	}
	if (headersOnly == 0)
	{
		duk_put_prop_string(ctx, -2, "headers");
	}
	ILibDestructPacket(packet);
	return(1);
}
void ILibDuktape_httpHeaders_PUSH(duk_context *ctx, void *chain)
{
	duk_push_c_function(ctx, ILibDuktape_httpHeaders, DUK_VARARGS);
}
void ILibDuktape_DescriptorEvents_PreSelect(void* object, fd_set *readset, fd_set *writeset, fd_set *errorset, int* blocktime)
{
	duk_context *ctx = (duk_context*)((void**)((ILibChain_Link*)object)->ExtraMemoryPtr)[0];
	void *h = ((void**)((ILibChain_Link*)object)->ExtraMemoryPtr)[1];
	if (h == NULL || ctx == NULL) { return; }

	int i = duk_get_top(ctx);
	int fd;

	duk_push_heapptr(ctx, h);												// [obj]
	duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Table);		// [obj][table]
	duk_enum(ctx, -1, DUK_ENUM_OWN_PROPERTIES_ONLY);						// [obj][table][enum]
	while (duk_next(ctx, -1, 1))											// [obj][table][enum][FD][emitter]
	{
		fd = (int)duk_to_int(ctx, -2);									
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Options);	// [obj][table][enum][FD][emitter][options]
		if (Duktape_GetBooleanProperty(ctx, -1, "readset", 0)) { FD_SET(fd, readset); }
		if (Duktape_GetBooleanProperty(ctx, -1, "writeset", 0)) { FD_SET(fd, writeset); }
		if (Duktape_GetBooleanProperty(ctx, -1, "errorset", 0)) { FD_SET(fd, errorset); }
		duk_pop_3(ctx);														// [obj][table][enum]
	}

	duk_set_top(ctx, i);
}
void ILibDuktape_DescriptorEvents_PostSelect(void* object, int slct, fd_set *readset, fd_set *writeset, fd_set *errorset)
{
	duk_context *ctx = (duk_context*)((void**)((ILibChain_Link*)object)->ExtraMemoryPtr)[0];
	void *h = ((void**)((ILibChain_Link*)object)->ExtraMemoryPtr)[1];
	if (h == NULL || ctx == NULL) { return; }

	int i = duk_get_top(ctx);
	int fd;

	duk_push_array(ctx);												// [array]
	duk_push_heapptr(ctx, h);											// [array][obj]
	duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Table);	// [array][obj][table]
	duk_enum(ctx, -1, DUK_ENUM_OWN_PROPERTIES_ONLY);					// [array][obj][table][enum]
	while (duk_next(ctx, -1, 1))										// [array][obj][table][enum][FD][emitter]
	{
		fd = (int)duk_to_int(ctx, -2);
		if (FD_ISSET(fd, readset) || FD_ISSET(fd, writeset) || FD_ISSET(fd, errorset))
		{
			duk_put_prop_index(ctx, -6, (duk_uarridx_t)duk_get_length(ctx, -6));		// [array][obj][table][enum][FD]
			duk_pop(ctx);												// [array][obj][table][enum]
		}
		else
		{
			duk_pop_2(ctx);												// [array][obj][table][enum]

		}
	}
	duk_pop_3(ctx);																						// [array]

	while (duk_get_length(ctx, -1) > 0)
	{
		duk_get_prop_string(ctx, -1, "pop");															// [array][pop]
		duk_dup(ctx, -2);																				// [array][pop][this]
		if (duk_pcall_method(ctx, 0) == 0)																// [array][emitter]
		{
			if ((fd = Duktape_GetIntPropertyValue(ctx, -1, ILibDuktape_DescriptorEvents_FD, -1)) != -1)
			{
				if (FD_ISSET(fd, readset))
				{
					ILibDuktape_EventEmitter_SetupEmit(ctx, duk_get_heapptr(ctx, -1), "readset");		// [array][emitter][emit][this][readset]
					duk_push_int(ctx, fd);																// [array][emitter][emit][this][readset][fd]
					duk_pcall_method(ctx, 2); duk_pop(ctx);												// [array][emitter]
				}
				if (FD_ISSET(fd, writeset))
				{
					ILibDuktape_EventEmitter_SetupEmit(ctx, duk_get_heapptr(ctx, -1), "writeset");		// [array][emitter][emit][this][writeset]
					duk_push_int(ctx, fd);																// [array][emitter][emit][this][writeset][fd]
					duk_pcall_method(ctx, 2); duk_pop(ctx);												// [array][emitter]
				}
				if (FD_ISSET(fd, errorset))
				{
					ILibDuktape_EventEmitter_SetupEmit(ctx, duk_get_heapptr(ctx, -1), "errorset");		// [array][emitter][emit][this][errorset]
					duk_push_int(ctx, fd);																// [array][emitter][emit][this][errorset][fd]
					duk_pcall_method(ctx, 2); duk_pop(ctx);												// [array][emitter]
				}
			}
		}
		duk_pop(ctx);																					// [array]
	}
	duk_set_top(ctx, i);
}
duk_ret_t ILibDuktape_DescriptorEvents_Remove(duk_context *ctx)
{
#ifdef WIN32
	if (duk_is_object(ctx, 0) && duk_has_prop_string(ctx, 0, "_ptr"))
	{
		// Windows Wait Handle
		HANDLE h = (HANDLE)Duktape_GetPointerProperty(ctx, 0, "_ptr");
		duk_push_this(ctx);													// [obj]
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_HTable);	// [obj][table]
		ILibChain_RemoveWaitHandle(duk_ctx_chain(ctx), h);
		duk_push_sprintf(ctx, "%p", h);	duk_del_prop(ctx, -2);				// [obj][table]
		if (Duktape_GetPointerProperty(ctx, -1, ILibDuktape_DescriptorEvents_CURRENT) == h)
		{
			duk_del_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_CURRENT);
		}
		return(0);
	}
#endif
	if (!duk_is_number(ctx, 0)) { return(ILibDuktape_Error(ctx, "Invalid Descriptor")); }
	ILibForceUnBlockChain(Duktape_GetChain(ctx));

	duk_push_this(ctx);													// [obj]
	duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Table);	// [obj][table]
	duk_dup(ctx, 0);													// [obj][table][key]
	if (!duk_is_null_or_undefined(ctx, 1) && duk_is_object(ctx, 1))
	{
		duk_get_prop(ctx, -2);											// [obj][table][value]
		if (duk_is_null_or_undefined(ctx, -1)) { return(0); }
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Options);	//..[table][value][options]
		if (duk_has_prop_string(ctx, 1, "readset")) { duk_push_false(ctx); duk_put_prop_string(ctx, -2, "readset"); }
		if (duk_has_prop_string(ctx, 1, "writeset")) { duk_push_false(ctx); duk_put_prop_string(ctx, -2, "writeset"); }
		if (duk_has_prop_string(ctx, 1, "errorset")) { duk_push_false(ctx); duk_put_prop_string(ctx, -2, "errorset"); }
		if(	Duktape_GetBooleanProperty(ctx, -1, "readset", 0)	== 0 && 
			Duktape_GetBooleanProperty(ctx, -1, "writeset", 0)	== 0 &&
			Duktape_GetBooleanProperty(ctx, -1, "errorset", 0)	== 0)
		{
			// No FD_SET watchers, so we can remove the entire object
			duk_pop_2(ctx);												// [obj][table]
			duk_dup(ctx, 0);											// [obj][table][key]
			duk_del_prop(ctx, -2);										// [obj][table]
		}
	}
	else
	{
		// Remove All FD_SET watchers for this FD
		duk_del_prop(ctx, -2);											// [obj][table]
	}
	return(0);
}
#ifdef WIN32
char *DescriptorEvents_Status[] = { "NONE", "INVALID_HANDLE", "TIMEOUT", "REMOVED", "EXITING", "ERROR" }; 
BOOL ILibDuktape_DescriptorEvents_WaitHandleSink(void *chain, HANDLE h, ILibWaitHandle_ErrorStatus status, void* user)
{
	BOOL ret = FALSE;
	duk_context *ctx = (duk_context*)((void**)user)[0];

	int top = duk_get_top(ctx);
	duk_push_heapptr(ctx, ((void**)user)[1]);								// [events]
	duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_HTable);		// [events][table]
	duk_push_sprintf(ctx, "%p", h);											// [events][table][key]
	duk_get_prop(ctx, -2);													// [events][table][val]
	if (!duk_is_null_or_undefined(ctx, -1))
	{
		void *hptr = duk_get_heapptr(ctx, -1);
		if (status != ILibWaitHandle_ErrorStatus_NONE) { duk_push_sprintf(ctx, "%p", h); duk_del_prop(ctx, -3); }
		duk_push_pointer(ctx, h); duk_put_prop_string(ctx, -3, ILibDuktape_DescriptorEvents_CURRENT);
		ILibDuktape_EventEmitter_SetupEmit(ctx, hptr, "signaled");			// [events][table][val][emit][this][signaled]
		duk_push_string(ctx, DescriptorEvents_Status[(int)status]);			// [events][table][val][emit][this][signaled][status]
		if (duk_pcall_method(ctx, 2) == 0)									// [events][table][val][undef]
		{
			ILibDuktape_EventEmitter_GetEmitReturn(ctx, hptr, "signaled");	// [events][table][val][undef][ret]
			if (duk_is_boolean(ctx, -1) && duk_get_boolean(ctx, -1) != 0)
			{
				ret = TRUE;
			}
		}	
		else
		{
			ILibDuktape_Process_UncaughtExceptionEx(ctx, "DescriptorEvents.signaled() threw an exception that will result in descriptor getting removed: ");
		}
		duk_set_top(ctx, top);
		duk_push_heapptr(ctx, ((void**)user)[1]);							// [events]
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_HTable);	// [events][table]

		if (ret == FALSE && Duktape_GetPointerProperty(ctx, -1, ILibDuktape_DescriptorEvents_CURRENT) == h)
		{
			//
			// We need to unhook the events to the descriptor event object, before we remove it from the table
			//
			duk_push_sprintf(ctx, "%p", h);									// [events][table][key]
			duk_get_prop(ctx, -2);											// [events][table][descriptorevent]
			duk_get_prop_string(ctx, -1, "removeAllListeners");				// [events][table][descriptorevent][remove]
			duk_swap_top(ctx, -2);											// [events][table][remove][this]
			duk_push_string(ctx, "signaled");								// [events][table][remove][this][signaled]
			duk_pcall_method(ctx, 1); duk_pop(ctx);							// [events][table]
			duk_push_sprintf(ctx, "%p", h);									// [events][table][key]
			duk_del_prop(ctx, -2);											// [events][table]
		}
		duk_del_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_CURRENT);	// [events][table]
	}
	duk_set_top(ctx, top);

	return(ret);
}
#endif
duk_ret_t ILibDuktape_DescriptorEvents_Add(duk_context *ctx)
{
	ILibDuktape_EventEmitter *e;
#ifdef WIN32
	if (duk_is_object(ctx, 0) && duk_has_prop_string(ctx, 0, "_ptr"))
	{
		// Adding a Windows Wait Handle
		HANDLE h = (HANDLE)Duktape_GetPointerProperty(ctx, 0, "_ptr");
		if (h != NULL)
		{
			// Normal Add Wait Handle
			char *metadata = "DescriptorEvents";
			int timeout = -1;
			duk_push_this(ctx);														// [events]
			ILibChain_Link *link = (ILibChain_Link*)Duktape_GetPointerProperty(ctx, -1, ILibDuktape_DescriptorEvents_ChainLink);
			duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_HTable);		// [events][table]
			if (Duktape_GetPointerProperty(ctx, -1, ILibDuktape_DescriptorEvents_CURRENT) == h)
			{
				// We are adding a wait handle from the event handler for this same signal, so remove this attribute,
				// so the signaler doesn't remove the object we are about to put in.
				duk_del_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_CURRENT);
			}
			duk_push_object(ctx);													// [events][table][value]
			duk_push_sprintf(ctx, "%p", h);											// [events][table][value][key]
			duk_dup(ctx, -2);														// [events][table][value][key][value]
			duk_dup(ctx, 0);
			duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_WaitHandle);	// [events][table][value][key][value]
			if (duk_is_object(ctx, 1)) { duk_dup(ctx, 1); }
			else { duk_push_object(ctx); }											// [events][table][value][key][value][options]
			if (duk_has_prop_string(ctx, -1, "metadata"))
			{
				duk_push_string(ctx, "DescriptorEvents, ");							// [events][table][value][key][value][options][str1]
				duk_get_prop_string(ctx, -2, "metadata");							// [events][table][value][key][value][options][str1][str2]
				duk_string_concat(ctx, -2);											// [events][table][value][key][value][options][str1][newstr]
				duk_remove(ctx, -2);												// [events][table][value][key][value][options][newstr]
				metadata = (char*)duk_get_string(ctx, -1);
				duk_put_prop_string(ctx, -2, "metadata");							// [events][table][value][key][value][options]
			}
			timeout = Duktape_GetIntPropertyValue(ctx, -1, "timeout", -1);
			duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_Options);		// [events][table][value][key][value]
			duk_put_prop(ctx, -4);													// [events][table][value]
			e = ILibDuktape_EventEmitter_Create(ctx);
			ILibDuktape_EventEmitter_CreateEventEx(e, "signaled");
			ILibChain_AddWaitHandleEx(duk_ctx_chain(ctx), h, timeout, ILibDuktape_DescriptorEvents_WaitHandleSink, link->ExtraMemoryPtr, metadata);
			return(1);
		}
		return(ILibDuktape_Error(ctx, "Invalid Parameter"));
	}
#endif

	if (!duk_is_number(ctx, 0)) { return(ILibDuktape_Error(ctx, "Invalid Descriptor")); }
	ILibForceUnBlockChain(Duktape_GetChain(ctx));

	duk_push_this(ctx);													// [obj]
	duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Table);	// [obj][table]
	duk_dup(ctx, 0);													// [obj][table][key]
	if (duk_has_prop(ctx, -2))											// [obj][table]
	{
		// There's already a watcher, so let's just merge the FD_SETS
		duk_dup(ctx, 0);												// [obj][table][key]
		duk_get_prop(ctx, -2);											// [obj][table][value]
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Options);	//..[table][value][options]
		if (Duktape_GetBooleanProperty(ctx, 1, "readset", 0) != 0) { duk_push_true(ctx); duk_put_prop_string(ctx, -2, "readset"); }
		if (Duktape_GetBooleanProperty(ctx, 1, "writeset", 0) != 0) { duk_push_true(ctx); duk_put_prop_string(ctx, -2, "writeset"); }
		if (Duktape_GetBooleanProperty(ctx, 1, "errorset", 0) != 0) { duk_push_true(ctx); duk_put_prop_string(ctx, -2, "errorset"); }
		duk_pop(ctx);													// [obj][table][value]
		return(1);
	}

	duk_push_object(ctx);												// [obj][table][value]
	duk_dup(ctx, 0);													// [obj][table][value][key]
	duk_dup(ctx, -2);													// [obj][table][value][key][value]
	e = ILibDuktape_EventEmitter_Create(ctx);	
	ILibDuktape_EventEmitter_CreateEventEx(e, "readset");
	ILibDuktape_EventEmitter_CreateEventEx(e, "writeset");
	ILibDuktape_EventEmitter_CreateEventEx(e, "errorset");
	duk_dup(ctx, 0);													// [obj][table][value][key][value][FD]
	duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_FD);		// [obj][table][value][key][value]
	duk_dup(ctx, 1);													// [obj][table][value][key][value][options]
	duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_Options);	// [obj][table][value][key][value]
	char* metadata = Duktape_GetStringPropertyValue(ctx, -1, "metadata", NULL);
	if (metadata != NULL)
	{
		duk_push_string(ctx, "DescriptorEvents, ");						// [obj][table][value][key][value][str1]
		duk_push_string(ctx, metadata);									// [obj][table][value][key][value][str1][str2]
		duk_string_concat(ctx, -2);										// [obj][table][value][key][value][newStr]
		duk_put_prop_string(ctx, -2, "metadata");						// [obj][table][value][key][value]
	}
	duk_put_prop(ctx, -4);												// [obj][table][value]

	return(1);
}
duk_ret_t ILibDuktape_DescriptorEvents_Finalizer(duk_context *ctx)
{
	ILibChain_Link *link = (ILibChain_Link*)Duktape_GetPointerProperty(ctx, 0, ILibDuktape_DescriptorEvents_ChainLink);
	void *chain = Duktape_GetChain(ctx);

	link->PreSelectHandler = NULL;
	link->PostSelectHandler = NULL;
	((void**)link->ExtraMemoryPtr)[0] = NULL;
	((void**)link->ExtraMemoryPtr)[1] = NULL;
	
	if (ILibIsChainBeingDestroyed(chain) == 0)
	{
		ILibChain_SafeRemove(chain, link);
	}

	return(0);
}

#ifndef WIN32
void ILibDuktape_DescriptorEvents_GetCount_results_final(void *chain, void *user)
{
	duk_context *ctx = (duk_context*)((void**)user)[0];
	void *hptr = ((void**)user)[1];
	duk_push_heapptr(ctx, hptr);											// [promise]
	duk_get_prop_string(ctx, -1, "_RES");									// [promise][res]
	duk_swap_top(ctx, -2);													// [res][this]
	duk_push_int(ctx, ILibChain_GetDescriptorCount(duk_ctx_chain(ctx)));	// [res][this][count]
	duk_pcall_method(ctx, 1); duk_pop(ctx);									// ...
	free(user);
}
void ILibDuktape_DescriptorEvents_GetCount_results(void *chain, void *user)
{
	ILibChain_RunOnMicrostackThreadEx2(chain, ILibDuktape_DescriptorEvents_GetCount_results_final, user, 1);
}
#endif
duk_ret_t ILibDuktape_DescriptorEvents_GetCount_promise(duk_context *ctx)
{
	duk_push_this(ctx);		// [promise]
	duk_dup(ctx, 0); duk_put_prop_string(ctx, -2, "_RES");
	duk_dup(ctx, 1); duk_put_prop_string(ctx, -2, "_REJ");
	return(0);
}
duk_ret_t ILibDuktape_DescriptorEvents_GetCount(duk_context *ctx)
{
	duk_eval_string(ctx, "require('promise');");								// [promise]
	duk_push_c_function(ctx, ILibDuktape_DescriptorEvents_GetCount_promise, 2);	// [promise][func]
	duk_new(ctx, 1);															// [promise]
	
#ifdef WIN32
	duk_get_prop_string(ctx, -1, "_RES");										// [promise][res]
	duk_dup(ctx, -2);															// [promise][res][this]
	duk_push_int(ctx, ILibChain_GetDescriptorCount(duk_ctx_chain(ctx)));		// [promise][res][this][count]
	duk_call_method(ctx, 1); duk_pop(ctx);										// [promise]
#else
	void **data = (void**)ILibMemory_Allocate(2 * sizeof(void*), 0, NULL, NULL);
	data[0] = ctx;
	data[1] = duk_get_heapptr(ctx, -1);
	ILibChain_InitDescriptorCount(duk_ctx_chain(ctx));
	ILibChain_RunOnMicrostackThreadEx2(duk_ctx_chain(ctx), ILibDuktape_DescriptorEvents_GetCount_results, data, 1);
#endif
	return(1);
}
char* ILibDuktape_DescriptorEvents_Query(void* chain, void *object, int fd, size_t *dataLen)
{
	char *retVal = ((ILibChain_Link*)object)->MetaData;
	*dataLen = strnlen_s(retVal, 1024);

	duk_context *ctx = (duk_context*)((void**)((ILibChain_Link*)object)->ExtraMemoryPtr)[0];
	void *h = ((void**)((ILibChain_Link*)object)->ExtraMemoryPtr)[1];
	if (h == NULL || ctx == NULL || !duk_ctx_is_alive(ctx)) { return(retVal); }
	int top = duk_get_top(ctx);

	duk_push_heapptr(ctx, h);												// [events]
	duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Table);		// [events][table]
	duk_push_int(ctx, fd);													// [events][table][key]
	if (duk_has_prop(ctx, -2) != 0)											// [events][table]
	{
		duk_push_int(ctx, fd); duk_get_prop(ctx, -2);						// [events][table][val]
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Options);	// [events][table][val][options]
		if (!duk_is_null_or_undefined(ctx, -1))
		{
			retVal = Duktape_GetStringPropertyValueEx(ctx, -1, "metadata", retVal, dataLen);
		}
	}

	duk_set_top(ctx, top);
	return(retVal);
}
duk_ret_t ILibDuktape_DescriptorEvents_descriptorAdded(duk_context *ctx)
{
	duk_push_this(ctx);																// [DescriptorEvents]
	if (duk_is_number(ctx, 0))
	{
		duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_Table);			// [DescriptorEvents][table]
		duk_dup(ctx, 0);															// [DescriptorEvents][table][key]
	}
	else
	{
		if (duk_is_object(ctx, 0) && duk_has_prop_string(ctx, 0, "_ptr"))
		{
			duk_get_prop_string(ctx, -1, ILibDuktape_DescriptorEvents_HTable);		// [DescriptorEvents][table]	
			duk_push_sprintf(ctx, "%p", Duktape_GetPointerProperty(ctx, 0, "_ptr"));// [DescriptorEvents][table][key]
		}
		else
		{
			return(ILibDuktape_Error(ctx, "Invalid Argument. Must be a descriptor or HANDLE"));
		}
	}
	duk_push_boolean(ctx, duk_has_prop(ctx, -2));
	return(1);
}
void ILibDuktape_DescriptorEvents_Push(duk_context *ctx, void *chain)
{
	ILibChain_Link *link = (ILibChain_Link*)ILibChain_Link_Allocate(sizeof(ILibChain_Link), 2 * sizeof(void*));
	link->MetaData = "DescriptorEvents";
	link->PreSelectHandler = ILibDuktape_DescriptorEvents_PreSelect;
	link->PostSelectHandler = ILibDuktape_DescriptorEvents_PostSelect;
	link->QueryHandler = ILibDuktape_DescriptorEvents_Query;

	duk_push_object(ctx);
	duk_push_pointer(ctx, link); duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_ChainLink);
	duk_push_object(ctx); duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_Table);
	duk_push_object(ctx); duk_put_prop_string(ctx, -2, ILibDuktape_DescriptorEvents_HTable);
	
	ILibDuktape_CreateFinalizer(ctx, ILibDuktape_DescriptorEvents_Finalizer);

	((void**)link->ExtraMemoryPtr)[0] = ctx;
	((void**)link->ExtraMemoryPtr)[1] = duk_get_heapptr(ctx, -1);
	ILibDuktape_CreateInstanceMethod(ctx, "addDescriptor", ILibDuktape_DescriptorEvents_Add, 2);
	ILibDuktape_CreateInstanceMethod(ctx, "removeDescriptor", ILibDuktape_DescriptorEvents_Remove, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "getDescriptorCount", ILibDuktape_DescriptorEvents_GetCount, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "descriptorAdded", ILibDuktape_DescriptorEvents_descriptorAdded, 1);

	ILibAddToChain(chain, link);
}
duk_ret_t ILibDuktape_Polyfills_filehash(duk_context *ctx)
{
	char *hash = duk_push_fixed_buffer(ctx, UTIL_SHA384_HASHSIZE);
	duk_push_buffer_object(ctx, -1, 0, UTIL_SHA384_HASHSIZE, DUK_BUFOBJ_NODEJS_BUFFER);
	if (GenerateSHA384FileHash((char*)duk_require_string(ctx, 0), hash) == 0)
	{
		return(1);
	}
	else
	{
		return(ILibDuktape_Error(ctx, "Error generating FileHash "));
	}
}

duk_ret_t ILibDuktape_Polyfills_ipv4From(duk_context *ctx)
{
	int v = duk_require_int(ctx, 0);
	ILibDuktape_IPV4AddressToOptions(ctx, v);
	duk_get_prop_string(ctx, -1, "host");
	return(1);
}

duk_ret_t ILibDuktape_Polyfills_global(duk_context *ctx)
{
	duk_push_global_object(ctx);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_isBuffer(duk_context *ctx)
{
	duk_push_boolean(ctx, duk_is_buffer_data(ctx, 0));
	return(1);
}
#if defined(_POSIX) && !defined(__APPLE__) && !defined(_FREEBSD)
duk_ret_t ILibDuktape_ioctl_func(duk_context *ctx)
{
	int fd = (int)duk_require_int(ctx, 0);
	int code = (int)duk_require_int(ctx, 1);
	duk_size_t outBufferLen = 0;
	char *outBuffer = Duktape_GetBuffer(ctx, 2, &outBufferLen);

	duk_push_int(ctx, ioctl(fd, _IOC(_IOC_READ | _IOC_WRITE, 'H', code, outBufferLen), outBuffer) ? errno : 0);
	return(1);
}
void ILibDuktape_ioctl_Push(duk_context *ctx, void *chain)
{
	duk_push_c_function(ctx, ILibDuktape_ioctl_func, DUK_VARARGS);
	ILibDuktape_WriteID(ctx, "ioctl");
}
#endif
void ILibDuktape_uuidv4_Push(duk_context *ctx, void *chain)
{	
	duk_push_object(ctx);
	char uuid[] = "module.exports = function uuidv4()\
						{\
							var b = Buffer.alloc(16);\
							b.randomFill();\
							var v = b.readUInt16BE(6) & 0xF1F;\
							v |= (4 << 12);\
							v |= (4 << 5);\
							b.writeUInt16BE(v, 6);\
							var ret = b.slice(0, 4).toString('hex') + '-' + b.slice(4, 6).toString('hex') + '-' + b.slice(6, 8).toString('hex') + '-' + b.slice(8, 10).toString('hex') + '-' + b.slice(10).toString('hex');\
							ret = '{' + ret.toLowerCase() + '}';\
							return (ret);\
						};";

	ILibDuktape_ModSearch_AddHandler_AlsoIncludeJS(ctx, uuid, sizeof(uuid) - 1);
}

duk_ret_t ILibDuktape_Polyfills_debugHang(duk_context *ctx)
{
	int val = duk_get_top(ctx) == 0 ? 30000 : duk_require_int(ctx, 0);

#ifdef WIN32
	Sleep(val);
#else
	sleep(val);
#endif

	return(0);
}

extern void checkForEmbeddedMSH_ex2(char *binPath, char **eMSH);
duk_ret_t ILibDuktape_Polyfills_MSH(duk_context *ctx)
{
	duk_eval_string(ctx, "process.execPath");	// [string]
	char *exepath = (char*)duk_get_string(ctx, -1);
	char *msh;
	duk_size_t s = 0;

	checkForEmbeddedMSH_ex2(exepath, &msh);
	if (msh == NULL)
	{
		duk_eval_string(ctx, "require('fs')");			// [fs]
		duk_get_prop_string(ctx, -1, "readFileSync");	// [fs][readFileSync]
		duk_swap_top(ctx, -2);							// [readFileSync][this]
#ifdef _POSIX
		duk_push_sprintf(ctx, "%s.msh", exepath);		// [readFileSync][this][path]
#else
		duk_push_string(ctx, exepath);					// [readFileSync][this][path]
		duk_string_split(ctx, -1, ".exe");				// [readFileSync][this][path][array]
		duk_remove(ctx, -2);							// [readFileSync][this][array]
		duk_array_join(ctx, -1, ".msh");				// [readFileSync][this][array][path]
		duk_remove(ctx, -2);							// [readFileSync][this][path]
#endif
		duk_push_object(ctx);							// [readFileSync][this][path][options]
		duk_push_string(ctx, "rb"); duk_put_prop_string(ctx, -2, "flags");
		if (duk_pcall_method(ctx, 2) == 0)				// [buffer]
		{
			msh = Duktape_GetBuffer(ctx, -1, &s);
		}
	}

	duk_push_object(ctx);														// [obj]
	if (msh != NULL)
	{
		if (s == 0) { s = ILibMemory_Size(msh); }
		parser_result *pr = ILibParseString(msh, 0, s, "\n", 1);
		parser_result_field *f = pr->FirstResult;
		int i;
		while (f != NULL)
		{
			if (f->datalength > 0)
			{
				i = ILibString_IndexOf(f->data, f->datalength, "=", 1);
				if (i >= 0)
				{
					duk_push_lstring(ctx, f->data, (duk_size_t)i);						// [obj][key]
					if (f->data[f->datalength - 1] == '\r')
					{
						duk_push_lstring(ctx, f->data + i + 1, f->datalength - i - 2);	// [obj][key][value]
					}
					else
					{
						duk_push_lstring(ctx, f->data + i + 1, f->datalength - i - 1);	// [obj][key][value]
					}
					duk_put_prop(ctx, -3);												// [obj]
				}
			}
			f = f->NextResult;
		}
		ILibDestructParserResults(pr);
		ILibMemory_Free(msh);
	}																					// [msh]

	if (duk_peval_string(ctx, "require('MeshAgent').getStartupOptions()") == 0)			// [msh][obj]
	{
		duk_enum(ctx, -1, DUK_ENUM_OWN_PROPERTIES_ONLY);								// [msh][obj][enum]
		while (duk_next(ctx, -1, 1))													// [msh][obj][enum][key][val]
		{
			if (duk_has_prop_string(ctx, -5, duk_get_string(ctx, -2)) == 0)
			{
				duk_put_prop(ctx, -5);													// [msh][obj][enum]
			}
			else
			{
				duk_pop_2(ctx);															// [msh][obj][enum]
			}
		}
		duk_pop(ctx);																	// [msh][obj]
	}
	duk_pop(ctx);																		// [msh]
	return(1);
}
#if defined(ILIBMEMTRACK) && !defined(ILIBCHAIN_GLOBAL_LOCK)
extern size_t ILib_NativeAllocSize;
extern ILibSpinLock ILib_MemoryTrackLock;
duk_ret_t ILibDuktape_Polyfills_NativeAllocSize(duk_context *ctx)
{
	ILibSpinLock_Lock(&ILib_MemoryTrackLock);
	duk_push_uint(ctx, ILib_NativeAllocSize);
	ILibSpinLock_UnLock(&ILib_MemoryTrackLock);
	return(1);
}
#endif
duk_ret_t ILibDuktape_Polyfills_WeakReference_isAlive(duk_context *ctx)
{
	duk_push_this(ctx);								// [weak]
	void **p = Duktape_GetPointerProperty(ctx, -1, "\xFF_heapptr");
	duk_push_boolean(ctx, ILibMemory_CanaryOK(p));
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_WeakReference_object(duk_context *ctx)
{
	duk_push_this(ctx);								// [weak]
	void **p = Duktape_GetPointerProperty(ctx, -1, "\xFF_heapptr");
	if (ILibMemory_CanaryOK(p))
	{
		duk_push_heapptr(ctx, p[0]);
	}
	else
	{
		duk_push_null(ctx);
	}
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_WeakReference(duk_context *ctx)
{
	duk_push_object(ctx);														// [weak]
	ILibDuktape_WriteID(ctx, "WeakReference");		
	duk_dup(ctx, 0);															// [weak][obj]
	void *j = duk_get_heapptr(ctx, -1);
	void **p = (void**)Duktape_PushBuffer(ctx, sizeof(void*));					// [weak][obj][buffer]
	p[0] = j;
	duk_put_prop_string(ctx, -2, Duktape_GetStashKey(duk_get_heapptr(ctx, -1)));// [weak][obj]

	duk_pop(ctx);																// [weak]

	duk_push_pointer(ctx, p); duk_put_prop_string(ctx, -2, "\xFF_heapptr");		// [weak]
	ILibDuktape_CreateInstanceMethod(ctx, "isAlive", ILibDuktape_Polyfills_WeakReference_isAlive, 0);
	ILibDuktape_CreateEventWithGetter_SetEnumerable(ctx, "object", ILibDuktape_Polyfills_WeakReference_object, 1);
	return(1);
}

duk_ret_t ILibDuktape_Polyfills_rootObject(duk_context *ctx)
{
	void *h = _duk_get_first_object(ctx);
	duk_push_heapptr(ctx, h);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_nextObject(duk_context *ctx)
{
	void *h = duk_require_heapptr(ctx, 0);
	void *next = _duk_get_next_object(ctx, h);
	if (next != NULL)
	{
		duk_push_heapptr(ctx, next);
	}
	else
	{
		duk_push_null(ctx);
	}
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_countObject(duk_context *ctx)
{
	void *h = _duk_get_first_object(ctx);
	duk_int_t i = 1;

	while (h != NULL)
	{
		if ((h = _duk_get_next_object(ctx, h)) != NULL) { ++i; }
	}
	duk_push_int(ctx, i);
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_hide(duk_context *ctx)
{
	duk_idx_t top = duk_get_top(ctx);
	duk_push_heap_stash(ctx);									// [stash]

	if (top == 0)
	{
		duk_get_prop_string(ctx, -1, "__STASH__");				// [stash][value]
	}
	else
	{
		if (duk_is_boolean(ctx, 0))
		{
			duk_get_prop_string(ctx, -1, "__STASH__");			// [stash][value]
			if (duk_require_boolean(ctx, 0))
			{
				duk_del_prop_string(ctx, -2, "__STASH__");
			}
		}
		else
		{
			duk_dup(ctx, 0);									// [stash][value]
			duk_dup(ctx, -1);									// [stash][value][value]
			duk_put_prop_string(ctx, -3, "__STASH__");			// [stash][value]
		}
	}
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_altrequire(duk_context *ctx)
{
	duk_size_t idLen;
	char *id = (char*)duk_get_lstring(ctx, 0, &idLen);

	duk_push_heap_stash(ctx);										// [stash]
	if (!duk_has_prop_string(ctx, -1, ILibDuktape_AltRequireTable))
	{
		duk_push_object(ctx); 
		duk_put_prop_string(ctx, -2, ILibDuktape_AltRequireTable);
	}
	duk_get_prop_string(ctx, -1, ILibDuktape_AltRequireTable);		// [stash][table]

	if (ILibDuktape_ModSearch_IsRequired(ctx, id, idLen) == 0)
	{
		// Module was not 'require'ed yet
		duk_push_sprintf(ctx, "global._legacyrequire('%s');", id);	// [stash][table][str]
		duk_eval(ctx);												// [stash][table][value]
		duk_dup(ctx, -1);											// [stash][table][value][value]
		duk_put_prop_string(ctx, -3, id);							// [stash][table][value]
	}
	else
	{
		// Module was already required, so we need to do some additional checks
		if (duk_has_prop_string(ctx, -1, id)) // Check to see if there is a new instance we can use
		{
			duk_get_prop_string(ctx, -1, id);							// [stash][table][value]
		}
		else
		{
			// There is not an instance here, so we need to instantiate a new alt instance
			duk_push_sprintf(ctx, "getJSModule('%s');", id);			// [stash][table][str]
			if (duk_peval(ctx) != 0)									// [stash][table][js]
			{
				// This was a native module, so just return it directly
				duk_push_sprintf(ctx, "global._legacyrequire('%s');", id);	
				duk_eval(ctx);												
				return(1);
			}
			duk_eval_string(ctx, "global._legacyrequire('uuid/v4')();");				// [stash][table][js][uuid]
			duk_push_sprintf(ctx, "%s_%s", id, duk_get_string(ctx, -1));// [stash][table][js][uuid][newkey]

			duk_push_global_object(ctx);				// [stash][table][js][uuid][newkey][g]
			duk_get_prop_string(ctx, -1, "addModule");	// [stash][table][js][uuid][newkey][g][addmodule]
			duk_remove(ctx, -2);						// [stash][table][js][uuid][newkey][addmodule]
			duk_dup(ctx, -2);							// [stash][table][js][uuid][newkey][addmodule][key]
			duk_dup(ctx, -5);							// [stash][table][js][uuid][newkey][addmodule][key][module]
			duk_call(ctx, 2);							// [stash][table][js][uuid][newkey][ret]
			duk_pop(ctx);								// [stash][table][js][uuid][newkey]
			duk_push_sprintf(ctx, "global._legacyrequire('%s');", duk_get_string(ctx, -1));
			duk_eval(ctx);								// [stash][table][js][uuid][newkey][newval]
			duk_dup(ctx, -1);							// [stash][table][js][uuid][newkey][newval][newval]
			duk_put_prop_string(ctx, -6, id);			// [stash][table][js][uuid][newkey][newval]
		}
	}
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_resolve(duk_context *ctx)
{
	char tmp[512];
	char *host = (char*)duk_require_string(ctx, 0);
	struct sockaddr_in6 addr[16];
	memset(&addr, 0, sizeof(addr));

	int i, count = ILibResolveEx2(host, 443, addr, 16);
	duk_push_array(ctx);															// [ret]
	duk_push_array(ctx);															// [ret][integers]

	for (i = 0; i < count; ++i)
	{
		if (ILibInet_ntop2((struct sockaddr*)(&addr[i]), tmp, sizeof(tmp)) != NULL)
		{
			duk_push_string(ctx, tmp);												// [ret][integers][string]
			duk_array_push(ctx, -3);												// [ret][integers]

			duk_push_int(ctx, ((struct sockaddr_in*)&addr[i])->sin_addr.s_addr);	// [ret][integers][value]
			duk_array_push(ctx, -2);												// [ret][integers]
		}
	}
	ILibDuktape_CreateReadonlyProperty_SetEnumerable(ctx, "_integers", 0);			// [ret]
	return(1);
}
duk_ret_t ILibDuktape_Polyfills_getModules(duk_context *ctx)
{
	char *id;
	duk_idx_t top;
	duk_push_heap_stash(ctx);											// [stash]
	duk_get_prop_string(ctx, -1, "ModSearchTable");						// [stash][table]
	duk_enum(ctx, -1, DUK_ENUM_OWN_PROPERTIES_ONLY);					// [stash][table][enum]
	duk_push_array(ctx);												// [stash][table][enum][array]
	top = duk_get_top(ctx);
	while (duk_next(ctx, -2, 0))										// [stash][table][enum][array][key]
	{
		id = (char*)duk_to_string(ctx, -1);
		if (ModSearchTable_Get(ctx, -4, "\xFF_Modules_File", id) > 0)	// [stash][table][enum][array][key][value]
		{	
			duk_pop(ctx);												// [stash][table][enum][array][key]
			duk_array_push(ctx, -2);									// [stash][table][enum][array]
		}
		duk_set_top(ctx, top);
	}
	return(1);
}
void ILibDuktape_Polyfills_Init(duk_context *ctx)
{
	ILibDuktape_ModSearch_AddHandler(ctx, "queue", ILibDuktape_Queue_Push);
	ILibDuktape_ModSearch_AddHandler(ctx, "DynamicBuffer", ILibDuktape_DynamicBuffer_Push);
	ILibDuktape_ModSearch_AddHandler(ctx, "stream", ILibDuktape_Stream_Init);
	ILibDuktape_ModSearch_AddHandler(ctx, "http-headers", ILibDuktape_httpHeaders_PUSH);

#ifndef MICROSTACK_NOTLS
	ILibDuktape_ModSearch_AddHandler(ctx, "pkcs7", ILibDuktape_PKCS7_Push);
#endif

#ifndef MICROSTACK_NOTLS
	ILibDuktape_ModSearch_AddHandler(ctx, "bignum", ILibDuktape_bignum_Push);
	ILibDuktape_ModSearch_AddHandler(ctx, "dataGenerator", ILibDuktape_dataGenerator_Push);
#endif
	ILibDuktape_ModSearch_AddHandler(ctx, "ChainViewer", ILibDuktape_ChainViewer_Push);
	ILibDuktape_ModSearch_AddHandler(ctx, "DescriptorEvents", ILibDuktape_DescriptorEvents_Push);
	ILibDuktape_ModSearch_AddHandler(ctx, "uuid/v4", ILibDuktape_uuidv4_Push);
#if defined(_POSIX) && !defined(__APPLE__) && !defined(_FREEBSD)
	ILibDuktape_ModSearch_AddHandler(ctx, "ioctl", ILibDuktape_ioctl_Push);
#endif


	// Global Polyfills
	duk_push_global_object(ctx);													// [g]
	ILibDuktape_WriteID(ctx, "Global");
	ILibDuktape_Polyfills_Array(ctx);
	ILibDuktape_Polyfills_String(ctx);
	ILibDuktape_Polyfills_Buffer(ctx);
	ILibDuktape_Polyfills_Console(ctx);
	ILibDuktape_Polyfills_byte_ordering(ctx);
	ILibDuktape_Polyfills_timer(ctx);
	ILibDuktape_Polyfills_object(ctx);
	ILibDuktape_Polyfills_function(ctx);
	
	ILibDuktape_CreateInstanceMethod(ctx, "addModuleObject", ILibDuktape_Polyfills_addModuleObject, 2);
	ILibDuktape_CreateInstanceMethod(ctx, "addModule", ILibDuktape_Polyfills_addModule, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "addCompressedModule", ILibDuktape_Polyfills_addCompressedModule, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "getModules", ILibDuktape_Polyfills_getModules, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "getJSModule", ILibDuktape_Polyfills_getJSModule, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "getJSModuleDate", ILibDuktape_Polyfills_getJSModuleDate, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "_debugHang", ILibDuktape_Polyfills_debugHang, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "_debugCrash", ILibDuktape_Polyfills_debugCrash, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "_debugGC", ILibDuktape_Polyfills_debugGC, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "_debug", ILibDuktape_Polyfills_debug, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "getSHA384FileHash", ILibDuktape_Polyfills_filehash, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "_ipv4From", ILibDuktape_Polyfills_ipv4From, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "_isBuffer", ILibDuktape_Polyfills_isBuffer, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "_MSH", ILibDuktape_Polyfills_MSH, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "WeakReference", ILibDuktape_Polyfills_WeakReference, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "_rootObject", ILibDuktape_Polyfills_rootObject, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "_nextObject", ILibDuktape_Polyfills_nextObject, 1);
	ILibDuktape_CreateInstanceMethod(ctx, "_countObjects", ILibDuktape_Polyfills_countObject, 0);
	ILibDuktape_CreateInstanceMethod(ctx, "_hide", ILibDuktape_Polyfills_hide, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "_altrequire", ILibDuktape_Polyfills_altrequire, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "resolve", ILibDuktape_Polyfills_resolve, 1);

#if defined(ILIBMEMTRACK) && !defined(ILIBCHAIN_GLOBAL_LOCK)
	ILibDuktape_CreateInstanceMethod(ctx, "_NativeAllocSize", ILibDuktape_Polyfills_NativeAllocSize, 0);
#endif

#ifndef MICROSTACK_NOTLS
	ILibDuktape_CreateInstanceMethod(ctx, "crc32c", ILibDuktape_Polyfills_crc32c, DUK_VARARGS);
	ILibDuktape_CreateInstanceMethod(ctx, "crc32", ILibDuktape_Polyfills_crc32, DUK_VARARGS);
#endif
	ILibDuktape_CreateEventWithGetter(ctx, "global", ILibDuktape_Polyfills_global);
	duk_pop(ctx);																	// ...

	ILibDuktape_Debugger_Init(ctx, 9091);
}

#ifdef __DOXY__
/*!
\brief String 
*/
class String
{
public:
	/*!
	\brief Finds a String within another String
	\param str \<String\> Substring to search for
	\return <Integer> Index of where the string was found. -1 if not found
	*/
	Integer indexOf(str);
	/*!
	\brief Extracts a String from a String.
	\param startIndex <Integer> Starting index to extract
	\param length <Integer> Number of characters to extract
	\return \<String\> extracted String
	*/
	String substr(startIndex, length);
	/*!
	\brief Extracts a String from a String.
	\param startIndex <Integer> Starting index to extract
	\param endIndex <Integer> Ending index to extract
	\return \<String\> extracted String
	*/
	String splice(startIndex, endIndex);
	/*!
	\brief Split String into substrings
	\param str \<String\> Delimiter to split on
	\return Array of Tokens
	*/
	Array<String> split(str);
	/*!
	\brief Determines if a String starts with the given substring
	\param str \<String\> substring 
	\return <boolean> True, if this String starts with the given substring
	*/
	boolean startsWith(str);
};
/*!
\brief Instances of the Buffer class are similar to arrays of integers but correspond to fixed-sized, raw memory allocations.
*/
class Buffer
{
public:
	/*!
	\brief Create a new Buffer instance of the specified number of bytes
	\param size <integer> 
	\return \<Buffer\> new Buffer instance
	*/
	Buffer(size);

	/*!
	\brief Returns the amount of memory allocated in  bytes
	*/
	integer length;
	/*!
	\brief Creates a new Buffer instance from an encoded String
	\param str \<String\> encoded String
	\param encoding \<String\> Encoding. Can be either 'base64' or 'hex'
	\return \<Buffer\> new Buffer instance
	*/
	static Buffer from(str, encoding);
	/*!
	\brief Decodes Buffer to a String
	\param encoding \<String\> Optional. Can be either 'base64' or 'hex'. If not specified, will just encode as an ANSI string
	\param start <integer> Optional. Starting offset. <b>Default:</b> 0
	\param end <integer> Optional. Ending offset (not inclusive) <b>Default:</b> buffer length
	\return \<String\> Encoded String
	*/
	String toString([encoding[, start[, end]]]);
	/*!
	\brief Returns a new Buffer that references the same memory as the original, but offset and cropped by the start and end indices.
	\param start <integer> Where the new Buffer will start. <b>Default:</b> 0
	\param end <integer> Where the new Buffer will end. (Not inclusive) <b>Default:</b> buffer length
	\return \<Buffer\> 
	*/
	Buffer slice([start[, end]]);
};
/*!
\brief Console
*/
class Console
{
public:
	/*!
	\brief Serializes the input parameters to the Console Display
	\param args <any>
	*/
	void log(...args);
};
/*!
\brief Global Timer Methods
*/
class Timers
{
public:
	/*!
	\brief Schedules the "immediate" execution of the callback after I/O events' callbacks. 
	\param callback <func> Function to call at the end of the event loop
	\param args <any> Optional arguments to pass when the callback is called
	\return Immediate for use with clearImmediate().
	*/
	Immediate setImmediate(callback[, ...args]);
	/*!
	\brief Schedules execution of a one-time callback after delay milliseconds. 
	\param callback <func> Function to call when the timeout elapses
	\param args <any> Optional arguments to pass when the callback is called
	\return Timeout for use with clearTimeout().
	*/
	Timeout setTimeout(callback, delay[, ...args]);
	/*!
	\brief Schedules repeated execution of callback every delay milliseconds.
	\param callback <func> Function to call when the timer elapses
	\param args <any> Optional arguments to pass when the callback is called
	\return Timeout for use with clearInterval().
	*/
	Timeout setInterval(callback, delay[, ...args]);

	/*!
	\brief Cancels a Timeout returned by setTimeout()
	\param timeout Timeout
	*/
	void clearTimeout(timeout);
	/*!
	\brief Cancels a Timeout returned by setInterval()
	\param interval Timeout
	*/
	void clearInterval(interval);
	/*!
	\brief Cancels an Immediate returned by setImmediate()
	\param immediate Immediate
	*/
	void clearImmediate(immediate);

	/*!
	\brief Scheduled Timer
	*/
	class Timeout
	{
	public:
	};
	/*!
	\implements Timeout
	\brief Scheduled Immediate
	*/
	class Immediate
	{
	public:
	};
};

/*!
\brief Global methods for byte ordering manipulation
*/
class BytesOrdering
{
public:
	/*!
	\brief Converts 2 bytes from network order to host order
	\param buffer \<Buffer\> bytes to convert
	\param offset <integer> offset to start
	\return <integer> host order value
	*/
	static integer ntohs(buffer, offset);
	/*!
	\brief Converts 4 bytes from network order to host order
	\param buffer \<Buffer\> bytes to convert
	\param offset <integer> offset to start
	\return <integer> host order value
	*/
	static integer ntohl(buffer, offset);
	/*!
	\brief Writes 2 bytes in network order
	\param buffer \<Buffer\> Buffer to write to
	\param offset <integer> offset to start writing
	\param val <integer> host order value to write
	*/
	static void htons(buffer, offset, val);
	/*!
	\brief Writes 4 bytes in network order
	\param buffer \<Buffer\> Buffer to write to
	\param offset <integer> offset to start writing
	\param val <integer> host order value to write
	*/
	static void htonl(buffer, offset, val);
};
#endif
