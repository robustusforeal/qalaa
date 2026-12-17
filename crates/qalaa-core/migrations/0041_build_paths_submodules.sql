-- Build settings: a build context folder, a Dockerfile path inside the repository, and an
-- opt-in to fetch git submodules. An empty path means "the repository root" and "Dockerfile".
--
-- Safe while the previous panel version runs: the columns have defaults and the old code
-- never reads them. To undo: drop the three columns.
ALTER TABLE app_build_config
    ADD COLUMN context_dir TEXT NOT NULL DEFAULT '' CHECK (length(context_dir) <= 200),
    ADD COLUMN dockerfile_path TEXT NOT NULL DEFAULT '' CHECK (length(dockerfile_path) <= 200),
    ADD COLUMN fetch_submodules BOOLEAN NOT NULL DEFAULT false;
