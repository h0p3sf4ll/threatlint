"""A canned HTTP response for fakes of the ServiceNow opener and the repository lookups."""

import io


class Response(io.BytesIO):
    """The body of one answered request, usable as a context manager like urlopen's result."""

    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False
