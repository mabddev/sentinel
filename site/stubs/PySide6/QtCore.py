"""The few Qt names that SENTINEL's non-window code imports."""


class QObject:
    def __init__(self, *args, **kwargs):
        pass


class QRunnable(QObject):
    pass


class QThreadPool(QObject):
    pass


class Signal:
    def __init__(self, *args):
        pass


def Slot(*args, **kwargs):
    return lambda function: function
