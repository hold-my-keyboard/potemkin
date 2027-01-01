#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <errno.h>
#include <limits.h>
#include <stdint.h>

#if defined(__wasm__)
#define POTEMKIN_IMPORT(mod, name) \
    __attribute__((import_module(mod), import_name(name)))
#else
#define POTEMKIN_IMPORT(mod, name)
#endif

POTEMKIN_IMPORT("potemkin_proc", "host_spawn")
extern int32_t potemkin_host_spawn(
    int32_t req_ptr, int32_t req_len, int32_t out_len_ptr);

POTEMKIN_IMPORT("potemkin_proc", "host_read_result")
extern int32_t potemkin_host_read_result(
    int32_t handle, int32_t out_ptr, int32_t out_cap);

POTEMKIN_IMPORT("potemkin_net", "host_http_request")
extern int32_t potemkin_host_http_request(
    int32_t req_ptr, int32_t req_len, int32_t out_len_ptr);

POTEMKIN_IMPORT("potemkin_net", "host_net_read")
extern int32_t potemkin_host_net_read(
    int32_t handle, int32_t out_ptr, int32_t out_cap);

POTEMKIN_IMPORT("potemkin_net", "host_socket_connect")
extern int32_t potemkin_host_socket_connect(
    int32_t host_ptr, int32_t host_len, int32_t port, int32_t out_err_ptr);

POTEMKIN_IMPORT("potemkin_net", "host_socket_send")
extern int32_t potemkin_host_socket_send(
    int32_t sock_id, int32_t data_ptr, int32_t data_len);

POTEMKIN_IMPORT("potemkin_net", "host_socket_recv")
extern int32_t potemkin_host_socket_recv(
    int32_t sock_id, int32_t out_ptr, int32_t out_cap);

POTEMKIN_IMPORT("potemkin_net", "host_socket_close")
extern int32_t potemkin_host_socket_close(int32_t sock_id);

static PyObject *
raise_oserror_from_ret(int32_t ret, int32_t explicit_err)
{
    int err = explicit_err;
    if (err <= 0) {
        if (ret == INT32_MIN) {
            err = EIO;
        }
        else if (ret < 0) {
            err = (int)(-ret);
        }
        else {
            err = EIO;
        }
    }
    errno = err;
    return PyErr_SetFromErrno(PyExc_OSError);
}

static PyObject *
call_json_handle_op(PyObject *args, int is_http)
{
    const char *req = NULL;
    Py_ssize_t req_len = 0;
    if (!PyArg_ParseTuple(args, "s#", &req, &req_len)) {
        return NULL;
    }
    if (req_len < 0 || req_len > INT32_MAX) {
        PyErr_SetString(PyExc_OverflowError, "request JSON exceeds 32-bit length");
        return NULL;
    }

    int32_t out_len = 0;
    int32_t handle = is_http
        ? potemkin_host_http_request(
            (int32_t)(uintptr_t)req,
            (int32_t)req_len,
            (int32_t)(uintptr_t)&out_len)
        : potemkin_host_spawn(
            (int32_t)(uintptr_t)req,
            (int32_t)req_len,
            (int32_t)(uintptr_t)&out_len);

    if (handle < 0) {
        return raise_oserror_from_ret(handle, 0);
    }
    if (out_len < 0) {
        if (is_http) {
            (void)potemkin_host_net_read(handle, 0, 0);
        }
        else {
            (void)potemkin_host_read_result(handle, 0, 0);
        }
        errno = EIO;
        return PyErr_SetFromErrno(PyExc_OSError);
    }

    size_t alloc_size = (size_t)out_len > 0 ? (size_t)out_len : 1;
    char *buf = (char *)PyMem_Malloc(alloc_size);
    if (buf == NULL) {
        if (is_http) {
            (void)potemkin_host_net_read(handle, 0, 0);
        }
        else {
            (void)potemkin_host_read_result(handle, 0, 0);
        }
        return PyErr_NoMemory();
    }

    int32_t n = is_http
        ? potemkin_host_net_read(handle, (int32_t)(uintptr_t)buf, out_len)
        : potemkin_host_read_result(handle, (int32_t)(uintptr_t)buf, out_len);
    if (n < 0) {
        PyMem_Free(buf);
        return raise_oserror_from_ret(n, 0);
    }
    if (n > out_len) {
        PyMem_Free(buf);
        errno = EIO;
        return PyErr_SetFromErrno(PyExc_OSError);
    }

    PyObject *res = PyUnicode_FromStringAndSize(buf, (Py_ssize_t)n);
    PyMem_Free(buf);
    return res;
}

static PyObject *
potemkin_spawn(PyObject *self, PyObject *args)
{
    (void)self;
    return call_json_handle_op(args, 0);
}

static PyObject *
potemkin_http_request(PyObject *self, PyObject *args)
{
    (void)self;
    return call_json_handle_op(args, 1);
}

static PyObject *
potemkin_socket_connect(PyObject *self, PyObject *args)
{
    (void)self;
    const char *host = NULL;
    Py_ssize_t host_len = 0;
    long port = 0;
    if (!PyArg_ParseTuple(args, "s#l", &host, &host_len, &port)) {
        return NULL;
    }
    if (host_len < 0 || host_len > INT32_MAX) {
        PyErr_SetString(PyExc_OverflowError, "host exceeds 32-bit length");
        return NULL;
    }
    if (port < 0 || port > 65535) {
        PyErr_SetString(PyExc_ValueError, "port must be in range 0..65535");
        return NULL;
    }

    int32_t out_err = 0;
    int32_t sock_id = potemkin_host_socket_connect(
        (int32_t)(uintptr_t)host,
        (int32_t)host_len,
        (int32_t)port,
        (int32_t)(uintptr_t)&out_err);
    if (sock_id < 0) {
        return raise_oserror_from_ret(sock_id, out_err);
    }
    return PyLong_FromLong((long)sock_id);
}

static PyObject *
potemkin_socket_send(PyObject *self, PyObject *args)
{
    (void)self;
    int sock_id = 0;
    Py_buffer view;
    if (!PyArg_ParseTuple(args, "iy*", &sock_id, &view)) {
        return NULL;
    }
    if (view.len < 0 || view.len > INT32_MAX) {
        PyBuffer_Release(&view);
        PyErr_SetString(PyExc_OverflowError, "payload exceeds 32-bit length");
        return NULL;
    }

    int32_t sent = potemkin_host_socket_send(
        (int32_t)sock_id,
        (int32_t)(uintptr_t)view.buf,
        (int32_t)view.len);
    PyBuffer_Release(&view);
    if (sent < 0) {
        return raise_oserror_from_ret(sent, 0);
    }
    return PyLong_FromLong((long)sent);
}

static PyObject *
potemkin_socket_recv(PyObject *self, PyObject *args)
{
    (void)self;
    int sock_id = 0;
    Py_ssize_t max_bytes = 0;
    if (!PyArg_ParseTuple(args, "in", &sock_id, &max_bytes)) {
        return NULL;
    }
    if (max_bytes < 0) {
        PyErr_SetString(PyExc_ValueError, "max_bytes must be non-negative");
        return NULL;
    }
    if (max_bytes > INT32_MAX) {
        max_bytes = INT32_MAX;
    }
    if (max_bytes == 0) {
        return PyBytes_FromStringAndSize("", 0);
    }

    char *buf = (char *)PyMem_Malloc((size_t)max_bytes);
    if (buf == NULL) {
        return PyErr_NoMemory();
    }

    int32_t n = potemkin_host_socket_recv(
        (int32_t)sock_id,
        (int32_t)(uintptr_t)buf,
        (int32_t)max_bytes);
    if (n < 0) {
        PyMem_Free(buf);
        return raise_oserror_from_ret(n, 0);
    }
    if (n > max_bytes) {
        PyMem_Free(buf);
        errno = EIO;
        return PyErr_SetFromErrno(PyExc_OSError);
    }

    PyObject *res = PyBytes_FromStringAndSize(buf, (Py_ssize_t)n);
    PyMem_Free(buf);
    return res;
}

static PyObject *
potemkin_socket_close(PyObject *self, PyObject *args)
{
    (void)self;
    int sock_id = 0;
    if (!PyArg_ParseTuple(args, "i", &sock_id)) {
        return NULL;
    }

    int32_t rc = potemkin_host_socket_close((int32_t)sock_id);
    if (rc < 0) {
        return raise_oserror_from_ret(rc, 0);
    }
    Py_RETURN_NONE;
}

static PyMethodDef potemkin_methods[] = {
    {"spawn", potemkin_spawn, METH_VARARGS,
     PyDoc_STR("Spawn a Potemkin virtual process with a JSON request and return JSON output.")},
    {"http_request", potemkin_http_request, METH_VARARGS,
     PyDoc_STR("Execute an HTTP/HTTPS request mediated by potemkin-net and return JSON response.")},
    {"socket_connect", potemkin_socket_connect, METH_VARARGS,
     PyDoc_STR("Connect a policy-mediated TCP socket and return its sock_id.")},
    {"socket_send", potemkin_socket_send, METH_VARARGS,
     PyDoc_STR("Send bytes over a connected Potemkin socket.")},
    {"socket_recv", potemkin_socket_recv, METH_VARARGS,
     PyDoc_STR("Receive up to max_bytes from a connected Potemkin socket.")},
    {"socket_close", potemkin_socket_close, METH_VARARGS,
     PyDoc_STR("Close a Potemkin socket.")},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef potemkin_module = {
    PyModuleDef_HEAD_INIT,
    "_potemkin",
    PyDoc_STR("Potemkin sandbox host bridge imports (potemkin_proc, potemkin_net)."),
    -1,
    potemkin_methods,
    NULL,
    NULL,
    NULL,
    NULL
};

PyMODINIT_FUNC
PyInit__potemkin(void)
{
    return PyModule_Create(&potemkin_module);
}
