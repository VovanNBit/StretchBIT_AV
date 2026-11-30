/*
 * StretchBIT: экспериментальный audit-only minifilter.
 * НЕ блокирует I/O, НЕ читает содержимое, НЕ выполняет карантин.
 * Не подключён к установщику/автозапуску. Сначала WDK + VM + Driver Verifier.
 */
#include <fltKernel.h>
#include "protocol.h"

DRIVER_INITIALIZE DriverEntry;

static PFLT_FILTER gFilter;
static PFLT_PORT gServerPort;
static PFLT_PORT gClientPort;
static KSPIN_LOCK gLock;
static FAST_MUTEX gDrainLock;
static PEPROCESS gClientProcess;  /* referenced: нет исключения по одному PID */
static BOOLEAN gStopping;
static ULONG gHead, gCount, gDropped;
static ULONGLONG gSequence;
static SBIT_EVENT gRing[SBIT_RING_EVENTS];
static SBIT_REPLY gReply;  /* один bounded буфер; gDrainLock сериализует drain */

static VOID ForgetClient(VOID)
{
    KIRQL irql;
    PEPROCESS process;
    KeAcquireSpinLock(&gLock, &irql);
    process = gClientProcess;
    gClientProcess = NULL;
    gHead = gCount = gDropped = 0;
    KeReleaseSpinLock(&gLock, irql);
    if (process != NULL) {
        ObDereferenceObject(process);
    }
}

static NTSTATUS Connect(
    PFLT_PORT ClientPort, PVOID ServerPortCookie, PVOID ConnectionContext,
    ULONG SizeOfContext, PVOID *ConnectionPortCookie)
{
    KIRQL irql;
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    if (SizeOfContext != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    /* ACL порта разрешает подключение только LocalSystem. */
    KeAcquireSpinLock(&gLock, &irql);
    if (gStopping || gClientProcess != NULL) {
        KeReleaseSpinLock(&gLock, irql);
        return STATUS_DEVICE_BUSY;
    }
    gClientProcess = PsGetCurrentProcess();
    ObReferenceObject(gClientProcess);
    gClientPort = ClientPort;
    gHead = gCount = gDropped = 0;
    KeReleaseSpinLock(&gLock, irql);
    *ConnectionPortCookie = NULL;
    return STATUS_SUCCESS;
}

static VOID Disconnect(PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(gFilter, &gClientPort);
    ForgetClient();
}

static NTSTATUS Message(
    PVOID PortCookie, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnOutputBufferLength)
{
    SBIT_REQUEST request;
    KIRQL irql;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG i;
    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;
    if (InputBuffer == NULL || InputBufferLength != sizeof(request) ||
        OutputBuffer == NULL || OutputBufferLength != sizeof(SBIT_REPLY)) {
        return STATUS_INVALID_BUFFER_SIZE;
    }
    /* FltMgr передаёт user buffers: никаких разыменований под spin lock. */
    __try {
        RtlCopyMemory(&request, InputBuffer, sizeof(request));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    if (request.Version != SBIT_PROTOCOL_VERSION || request.Command != SBIT_COMMAND_DRAIN) {
        return STATUS_INVALID_PARAMETER;
    }
    ExAcquireFastMutex(&gDrainLock);
    RtlZeroMemory(&gReply, sizeof(gReply));
    gReply.ByteSize = sizeof(gReply);
    gReply.Version = SBIT_PROTOCOL_VERSION;
    KeAcquireSpinLock(&gLock, &irql);
    gReply.Count = min(gCount, SBIT_BATCH_EVENTS);
    gReply.Dropped = gDropped;
    gDropped = 0;
    for (i = 0; i < gReply.Count; ++i) {
        gReply.Events[i] = gRing[gHead];
        gHead = (gHead + 1) % SBIT_RING_EVENTS;
        --gCount;
    }
    KeReleaseSpinLock(&gLock, irql);
    __try {
        RtlCopyMemory(OutputBuffer, &gReply, sizeof(gReply));
        *ReturnOutputBufferLength = sizeof(gReply);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();  /* audit snapshot потерян, I/O не задерживается */
    }
    ExReleaseFastMutex(&gDrainLock);
    return status;
}

static VOID Record(PFLT_CALLBACK_DATA Data, ULONG Operation, ULONG NameOptions)
{
    PFLT_FILE_NAME_INFORMATION name = NULL;
    SBIT_EVENT event;
    KIRQL irql;
    BOOLEAN enabled;
    ULONG tail;
    if (Data->RequestorMode != UserMode || KeGetCurrentIrql() > APC_LEVEL) {
        return;
    }
    KeAcquireSpinLock(&gLock, &irql);
    enabled = !gStopping && gClientProcess != NULL &&
              FltGetRequestorProcess(Data) != gClientProcess;
    KeReleaseSpinLock(&gLock, irql);
    if (!enabled || !NT_SUCCESS(FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | NameOptions, &name))) {
        return;
    }
    if (name->Name.Length == 0 || name->Name.Length > sizeof(event.Name)) {
        FltReleaseFileNameInformation(name);
        return;  /* длинные пути не обрезаем в другой валидный путь */
    }
    RtlZeroMemory(&event, sizeof(event));
    event.ProcessId = (ULONGLONG)(ULONG_PTR)FltGetRequestorProcessId(Data);
    event.Operation = Operation;
    event.NameBytes = name->Name.Length;
    RtlCopyMemory(event.Name, name->Name.Buffer, name->Name.Length);
    FltReleaseFileNameInformation(name);
    KeAcquireSpinLock(&gLock, &irql);
    if (!gStopping && gClientProcess != NULL &&
        FltGetRequestorProcess(Data) != gClientProcess) {
        if (gCount == SBIT_RING_EVENTS) {
            if (gDropped != MAXULONG) {
                ++gDropped;
            }
        } else {
            event.Sequence = ++gSequence;
            tail = (gHead + gCount) % SBIT_RING_EVENTS;
            gRing[tail] = event;
            ++gCount;
        }
    }
    KeReleaseSpinLock(&gLock, irql);
}

static FLT_POSTOP_CALLBACK_STATUS SafePostCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);
    Record(Data, SBIT_EVENT_OPEN, FLT_FILE_NAME_QUERY_DEFAULT);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static FLT_POSTOP_CALLBACK_STATUS PostCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    FLT_POSTOP_CALLBACK_STATUS result = FLT_POSTOP_FINISHED_PROCESSING;
    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE ||
        FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        FlagOn(FltObjects->FileObject->Flags, FO_VOLUME_OPEN | FO_STREAM_FILE)) {
        return result;
    }
    (VOID)FltDoCompletionProcessingWhenSafe(
        Data, FltObjects, CompletionContext, Flags, SafePostCreate, &result);
    return result;
}

static FLT_PREOP_CALLBACK_STATUS PreCleanup(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    if (FltObjects->FileObject->WriteAccess) {
        /* Не доказывает запись/закрытие всех handles. Только audit hint. */
        Record(Data, SBIT_EVENT_WRITABLE_CLEANUP, FLT_FILE_NAME_QUERY_CACHE_ONLY);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS Unload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    KIRQL irql;
    UNREFERENCED_PARAMETER(Flags);
    KeAcquireSpinLock(&gLock, &irql);
    gStopping = TRUE;
    KeReleaseSpinLock(&gLock, irql);
    FltCloseCommunicationPort(gServerPort);
    FltCloseClientPort(gFilter, &gClientPort);
    FltUnregisterFilter(gFilter);
    ForgetClient();
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION Operations[] = {
    { IRP_MJ_CREATE, 0, NULL, PostCreate },
    { IRP_MJ_CLEANUP, 0, PreCleanup, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION Registration = {
    sizeof(FLT_REGISTRATION), FLT_REGISTRATION_VERSION, 0,
    NULL, Operations, Unload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    SECURITY_DESCRIPTOR descriptor;
    DECLSPEC_ALIGN(4) UCHAR aclStorage[
        sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
    PACL acl = (PACL)aclStorage;
    OBJECT_ATTRIBUTES attributes;
    UNICODE_STRING port = RTL_CONSTANT_STRING(L"\\StretchBITAuditPort");
    UNREFERENCED_PARAMETER(RegistryPath);
    KeInitializeSpinLock(&gLock);
    ExInitializeFastMutex(&gDrainLock);
    status = FltRegisterFilter(DriverObject, &Registration, &gFilter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = RtlCreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION);
    if (NT_SUCCESS(status)) {
        status = RtlCreateAcl(acl, sizeof(aclStorage), ACL_REVISION);
    }
    if (NT_SUCCESS(status)) {
        status = RtlAddAccessAllowedAce(
            acl, ACL_REVISION, FLT_PORT_ALL_ACCESS, SeExports->SeLocalSystemSid);
    }
    if (NT_SUCCESS(status)) {
        status = RtlSetDaclSecurityDescriptor(&descriptor, TRUE, acl, FALSE);
    }
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&attributes, &port,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &descriptor);
        status = FltCreateCommunicationPort(gFilter, &gServerPort, &attributes,
                                            NULL, Connect, Disconnect, Message, 1);
    }
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(gFilter);
        return status;
    }
    status = FltStartFiltering(gFilter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(gServerPort);
        FltCloseClientPort(gFilter, &gClientPort);
        FltUnregisterFilter(gFilter);
        ForgetClient();
    }
    return status;
}
