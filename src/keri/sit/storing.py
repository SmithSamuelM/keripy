# -*- encoding: utf-8 -*-
"""
keri.sit.storing module

In memory db storage for SIT parts namely leafs and nodes  mimics StructSuber
interface
"""

from typing import Type, Union, NamedTuple
from collections.abc import Iterable
from ..help import helping, NonStringIterable, isNamedtuple

from keri.core.coring import Matter, Noncer
from keri.core.structing import Structor


class Store():
    """Store provides speedy in memory storage of SIT parts, namely leaves and
    nodes as Leafages and Nodages respectively. Serializes to the more memory
    efficient qb2 format instead of more user friendly qb64

    Class Attributes:
        Sep (str): separator for combining key iterables. Defalut is '.'

    Attributes:
        sep (str): separator for combining keys tuple of strs into key bytes
        clan (Type[NamedTuple]|None): namedtuple class object reference of data
                            from  Structor.Clans/Structor.Casts. Applicable when
                            .strict. Must not be None when .strict
        strict (bool): True means enforce val isinstance of .clan
                       False means do not enforce. Default False
        store (dict): key value storage
    """
    Sep = '.'  # separator for combining key iterables

    def __init__(self, sep: str=None, clan: Type[NamedTuple|None]=None,
                       strict: bool=False, **kwa):
        """Initialize Instance

        Parameters:
            sep (str): separator to convert keys iterator to key bytes for db key
                default is self.Sep == '.'
            clan (Type[NamedTuple]|None): namedtuple class object reference of data
                                          from Structor.Clans/Structor.Casts.
                                          Applicable when .strict
                                          Must not be None when .strict
            strict (bool): True means enforce val isinstance of .clan
                           False means do not enforce. Default False

        """
        self.sep = sep if sep is not None else self.Sep
        if clan is not None and clan not in Structor.Clans:
            raise TypeError("Invalid type of {clan=}")
        self.clan = clan
        self.strict = bool(strict)
        if self.strict and self.clan is None:
            raise ValueError(f"Missing clan when strict")

        self.store = dict()



    def _tokey(self, keys: Matter|str|bytes|memoryview|Iterable, topive: bool=False):
        """Converts keys to key bytes with proper separators and returns key bytes.
        If keys is already str or bytes or memoryview then returns key bytes.
        Else If keys is iterable (non-str) of strs or bytes then joins with
        separator converts to key bytes and returns. When keys is iterable and
        topive is True then enables partial key from top branch of key space given
        by partial keys by appending separator to end of partial key

        Returns:
            key (bytes): each element of keys is joined by .sep. If topive then
                last char of key is .sep

        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable[str|bytes|memoryview]): db key or
                Iterable of (str|bytes|memoryview) to form key.
            topive (bool): True means treat as partial key tuple from top branch of
                key space given by partial keys. Resultant key ends in .sep
                character.
                False means treat as full branch in key space. Resultant key
                does not end in .sep character.
                When last item in keys is empty str then will treat as
                partial ending in sep regardless of topive value
        """
        if isinstance(keys, NonStringIterable):
            keys = tuple(key.qb64 if isinstance(key, Matter) else key for key in keys)
        elif isinstance(keys, Matter):
            keys = tuple(keys.qb64)
        if hasattr(keys, "encode"):  # str
            return keys.encode()
        if isinstance(keys, memoryview):  # memoryview of bytes
            return bytes(keys)  # return bytes
        elif hasattr(keys, "decode"): # bytes
            return keys
        if topive and keys[-1]:  # topive and keys is not already partial
            keys = tuple(keys) + ('',)  # cat empty str so join adds trailing sep
        return (self.sep.join(key if hasattr(key, "encode") else bytes(key).decode()
                              for key in keys).encode())  # bytes(key) converts memoryview


    def _tokeys(self, key: str|bytes|memoryview):
        """Converts key bytes to keys tuple of strs by decoding and then splitting
        at separator .sep.

        Returns:
            keys (tuple[str]): makes tuple by splitting key at sep

        Parameters:
            key (str|bytes|memoryview): db key.
        """
        if isinstance(key, memoryview):  # memoryview of bytes
            key = bytes(key)
        if hasattr(key, "decode"):  # bytes
            key = key.decode()  # convert to str
        keys = tuple(key.split(self.sep))
        return tuple(Noncer(nonce=key) for key in keys)


    def _ser(self, val: NamedTuple):
        """Serialize value to bytes to store in db

        Parameters:
            val (NamedTuple): instance whose class is in Structor.Clans

        Returns:
            bytes: serialized qb64b bytes suitable for db storage.

        Raises:
            TypeError: wrong instance class
        """
        if not isNamedtuple(val):
            raise TypeError(f"Invalid type={type(val)} not NamedTuple")

        if self.strict and not isinstance(val, self.clan):
            raise TypeError(f"Expected {self.clan}, got {type(val)}.")

        # we could make StructSuber more general by allowing the val's class
        # be looked up and use it instead of .clan then .clan is the default
        # but not forced
        clan = val.__class__
        if clan not in Structor.Clans:
            raise TypeError(f"Invalid type of {clan=} for {val=}")

        if isinstance(getattr(val, val._fields[0]), str):
            structor = Structor(gang=val, clan=clan)
        else:
            structor = Structor(data=val, clan=clan)
        sep = self.sep.encode()  # make bytes

        return sep.join((clan.__name__.encode(), structor.qb2))  # make bytes


    def _des(self, val: memoryview | bytes):
        """Deserialize val to NamedTuple instance from Structor.Clans given by
        Structor instance .data with field values as Matter instances

        Parameters:
            val (memoryview | bytes): convertable to Structor data namedtuple
                                      whose class in in Structor.Clans
        """
        if isinstance(val, memoryview):  # memoryview is always bytes
            val = bytes(val)  # convert to bytes

        clan, qb2 = val.split(self.sep.encode(), maxsplit=1)  # left split
        clan = clan.decode()  # make str
        try:
            clan = Structor.Clans[clan]  # convert from .__name__ to class
        except KeyError as ex:
            raise TypeError(f"Invalid type of {clan=}") from ex

        if self.strict and not issubclass(clan, self.clan):
            raise TypeError(f"Expected type={self.clan}, got {clan}")

        # we could make StructSuber more general by allowing the clan stored
        # to be the orginally serialized val's class instead of .clan
        # then .clan is the default but not forced
        return Structor(clan=clan, qb2=qb2).data


    def put(self, keys: Matter|str|bytes|memoryview|Iterable, val: NamedTuple):
        """Puts val at key made from keys. Does not overwrite

        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key
            val (NamedTuple): value with fields as either Matter instances or qb64

        Returns:
            result (bool): True If successful, False otherwise, such as key
                           already in database.
        """
        key=self._tokey(keys)  # convert to qb2 for compact storage
        val=self._ser(val)  # convert to qb2 for compact storage

        if key in self.store:
            return False  # already in .store

        self.store[key] = val
        return True



    def pin(self, keys: Matter|str|bytes|memoryview|Iterable, val: NamedTuple):
        """Pins (sets) val at key made from keys. Overwrites.

        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key
            val (NamedTuple): value with fields as either Matter instances or qb64

        Returns:
            result (bool): True If successful. False otherwise.
        """
        key=self._tokey(keys)  # convert to qb2 for compact storage
        val=self._ser(val)  # convert to qb2 for compact storage
        self.store[key] = val
        return True


    def get(self, keys: Union[str, Iterable]):
        """Gets val at keys

        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key

        Returns:
            val (NamedTuple|None): value with fields as Matter instances
                                   None if no entry at keys

        Usage:
            Use walrus operator to catch and raise missing entry
            if (data := mydb.get(keys)) is None:
            raise ExceptionHere
            use data here
        """
        key=self._tokey(keys)
        val = self.store.get(key)
        return (self._des(val) if val is not None else None)


    def rem(self, keys: Union[str, Iterable]):
        """Removes entry at keys. This safe if keys empty or missing then

        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key

        Returns:
            result (bool): True if key exists so delete successful.
                           False if key empty or missing from db

        Raises KeyError if key to big or otherwise bad
        """
        key=self._tokey(keys)
        try:
            del self.store[key]
        except KeyError as ex:
            return False
        return True


    def cnt(self):
        """Counts all the entries in .store.

        Returns:
            cnt (int): count of all entries
        """
        return len(self.store)


