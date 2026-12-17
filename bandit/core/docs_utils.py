#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import bandit


def get_url(bid):
    # where our docs are hosted
    base_url = f"https://bandit.readthedocs.io/en/{bandit.__version__}/"

    # NOTE(tkelsey): for some reason this import can't be found when stevedore
    # loads up the formatter plugin that imports this file. It is available
    # later though.
    from bandit.core import extension_loader

    info = extension_loader.MANAGER.plugins_by_id.get(bid)
    if info is not None:
        # B508/B509 doc files match entry-point name rather than function name.
        slug = (
            info.name if bid in ("B508", "B509") else info.plugin.__name__
        )
        return f"{base_url}plugins/{bid.lower()}_{slug}.html"

    info = extension_loader.MANAGER.blacklist_by_id.get(bid)
    if info is not None:
        template = "blacklists/blacklist_{kind}.html#{id}-{name}"
        name = info["name"].replace("_", "-")
        item_id = info["id"]

        if item_id.startswith("B3"):  # B3XX
            # Some of the links are combined, so we have exception cases
            if item_id in ["B304", "B305"]:
                item_id = "b304-b305"
                name = "ciphers-and-modes"
            elif item_id in [
                "B313",
                "B314",
                "B315",
                "B316",
                "B317",
                "B318",
                "B319",
            ]:
                item_id = "b313-b319"
                name = "xml"
            ext = template.format(kind="calls", id=item_id, name=name)
        else:
            ext = template.format(kind="imports", id=item_id, name=name)

        return base_url + ext.lower()

    return base_url  # no idea, give the docs main page
